package root

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/docker/docker-agent/pkg/app"
	"github.com/docker/docker-agent/pkg/cli"
	"github.com/docker/docker-agent/pkg/config"
	"github.com/docker/docker-agent/pkg/config/hcl"
	"github.com/docker/docker-agent/pkg/config/legacy"
	"github.com/docker/docker-agent/pkg/config/sources"
	"github.com/docker/docker-agent/pkg/hooks/builtins"
	pathx "github.com/docker/docker-agent/pkg/path"
	"github.com/docker/docker-agent/pkg/paths"
	"github.com/docker/docker-agent/pkg/permissions"
	"github.com/docker/docker-agent/pkg/programresume"
	"github.com/docker/docker-agent/pkg/runtime"
	"github.com/docker/docker-agent/pkg/session"
	"github.com/docker/docker-agent/pkg/teamloader"
	"github.com/docker/docker-agent/pkg/tui"
	"github.com/docker/docker-agent/pkg/userconfig"
)

type (
	resumeTokenKey    struct{}
	resumeReporterKey struct{}
)

// resumeTTYCheck reports whether stdin and stdout are interactive terminals.
// Overridden only in unit tests that exercise non-TTY harnesses.
var resumeTTYCheck = func() bool {
	return isatty.IsTerminal(os.Stdin.Fd()) && isatty.IsTerminal(os.Stdout.Fd())
}

const (
	defaultResumeThrottle     = time.Second
	defaultResumeCloseTimeout = 2 * time.Second
)

type resumeReporter struct {
	ctx            context.Context //nolint:containedctx // Reporter is scoped to this invocation.
	token          string
	instanceID     string
	command        []string
	agent          string
	agentCanonical string
	configDir      string
	dataDir        string
	sessionDB      string
	out            io.Writer
	throttleWindow time.Duration
	closeTimeout   time.Duration

	// ioMu serializes persistence and stdout writes; never acquire ioMu while holding mu.
	ioMu   sync.Mutex
	pruned bool
	wg     sync.WaitGroup

	// mu protects in-memory coordination fields only and is never held across I/O.
	mu                sync.Mutex
	store             *programresume.InstanceStore
	last              string
	lastStateJSON     string
	hasPersistedState bool
	hasTerminalReport bool
	pinnedCWDs        map[string]string
	lastCheck         time.Time
	lastCheckedKey    string
	force             bool
	current           string
	generation        uint64
	activeGeneration  uint64
	checking          bool
	cleared           bool
	closed            bool
	wanted            *resumeLookup
	retryTimer        *time.Timer
	stopCtxCancel     func() bool
}

func programResumeFromContext(ctx context.Context) *resumeReporter {
	r, _ := ctx.Value(resumeReporterKey{}).(*resumeReporter)
	return r
}

func buildResumeCommand(executable, absDataDir string, explicitDataDir bool, instanceID string) []string {
	if explicitDataDir {
		return []string{executable, "--data-dir", absDataDir, "run", "--resume-instance", instanceID}
	}
	return []string{executable, "run", "--resume-instance", instanceID}
}

func dataDirExplicitlyConfigured(cmd *cobra.Command) bool {
	if cmd != nil && (cmd.Flags().Changed("data-dir") || cmd.InheritedFlags().Changed("data-dir")) {
		return true
	}
	return os.Getenv(envDataDir) != ""
}

// withProgramResume attaches an instance reporter to ctx when the invocation
// can be safely reproduced via --resume-instance. Prompts, attachments,
// environment overrides, and unsupported flags are deliberately not reported.
func (f *runExecFlags) withProgramResume(ctx context.Context, cmd *cobra.Command, args []string, useTUI bool) context.Context {
	token, _ := ctx.Value(resumeTokenKey{}).(string)
	if !programresume.ValidToken(token) || !useTUI || !resumeTTYCheck() || len(args) != 1 {
		return ctx
	}
	if f.lean || f.sandbox || f.sandboxOptions.Cloud || f.remoteAddress != "" ||
		f.recordPath != "" || f.fakeResponses != "" || f.dryRun || f.tour ||
		f.exitAfterResponse || f.sessionReadOnly || f.worktree || f.worktreePR != "" {
		return ctx
	}
	if !resumeFlagsSupported(cmd) || resumeEnvironmentChangesTarget(ctx, f) {
		return ctx
	}
	agent, agentCanonical, ok := resolveResumeAgent(args[0])
	if !ok {
		return ctx
	}
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		return ctx
	}
	db, err := pathx.ExpandHomeDir(sessionDBPath(f.sessionDB))
	if err != nil {
		return ctx
	}
	db, err = filepath.Abs(db)
	if err != nil {
		return ctx
	}
	configDir, err := filepath.Abs(paths.GetConfigDir())
	if err != nil {
		return ctx
	}
	dataDir, err := filepath.Abs(paths.GetDataDir())
	if err != nil {
		return ctx
	}
	instanceID, err := programresume.NewInstanceID()
	if err != nil {
		return ctx
	}
	explicitDataDir := dataDirExplicitlyConfigured(cmd)
	r := &resumeReporter{
		ctx:            ctx,
		token:          token,
		instanceID:     instanceID,
		command:        buildResumeCommand(executable, dataDir, explicitDataDir, instanceID),
		agent:          agent,
		agentCanonical: agentCanonical,
		configDir:      configDir,
		dataDir:        dataDir,
		sessionDB:      db,
		out:            os.Stdout,
	}
	return context.WithValue(ctx, resumeReporterKey{}, r)
}

func resolveResumeAgent(arg string) (absPath, canonicalPath string, ok bool) {
	if arg == "" || slices.Contains(sources.BuiltinAgentNames(), arg) || config.IsOCIReference(arg) || config.IsURLReference(arg) {
		return "", "", false
	}
	userCfg, err := userconfig.Load()
	if err != nil {
		return "", "", false
	}
	if _, isAlias := userCfg.GetAlias(arg); isAlias {
		return "", "", false
	}
	absPath = arg
	if !filepath.IsAbs(absPath) {
		absPath, err = filepath.Abs(absPath)
		if err != nil {
			return "", "", false
		}
	}
	info, err := os.Stat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", false
	}
	canonicalPath, err = filepath.EvalSymlinks(absPath)
	if err != nil || !filepath.IsAbs(canonicalPath) {
		return "", "", false
	}
	return absPath, canonicalPath, true
}

func (r *resumeReporter) openStore() error {
	r.ioMu.Lock()
	defer r.ioMu.Unlock()
	r.mu.Lock()
	if r.store != nil {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	if _, err := os.Lstat(r.dataDir); errors.Is(err, os.ErrNotExist) {
		_ = os.MkdirAll(r.dataDir, 0o700)
	}
	store, err := programresume.OpenInstanceStore(r.dataDir)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.store = store
	return nil
}

func (r *resumeReporter) closeStore() {
	r.mu.Lock()
	r.stopRetryTimerLocked()
	if r.stopCtxCancel != nil {
		r.stopCtxCancel()
		r.stopCtxCancel = nil
	}
	store := r.store
	cleared := r.cleared
	timeout := r.closeTimeout
	if timeout <= 0 {
		timeout = defaultResumeCloseTimeout
	}
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	timedOut := false
	select {
	case <-done:
	case <-time.After(timeout):
		timedOut = true
	}

	r.mu.Lock()
	r.closed = true
	r.generation++
	r.wanted = nil
	r.mu.Unlock()

	if timedOut {
		// Stalled I/O (such as a wedged PTY): do not block shutdown on ioMu,
		// still remove the instance file on intentional exit, and leave store
		// open until process exit so the stalled worker never races Close.
		if cleared && r.ctx.Err() == nil && store != nil {
			_ = store.Delete(r.instanceID)
		}
		return
	}

	r.ioMu.Lock()
	defer r.ioMu.Unlock()
	r.mu.Lock()
	store = r.store
	r.store = nil
	needDelete := r.cleared && r.ctx.Err() == nil && r.hasPersistedState
	needClear := r.cleared && r.ctx.Err() == nil && r.hasTerminalReport
	r.mu.Unlock()

	if needDelete || needClear {
		r.performClearIO(store, needDelete, needClear)
	}
	if store != nil {
		_ = store.Close()
	}
}

func sameResumeDirectory(a, b string) bool {
	left, err := os.Stat(a)
	if err != nil || !left.IsDir() {
		return false
	}
	right, err := os.Stat(b)
	return err == nil && right.IsDir() && os.SameFile(left, right)
}

func resumeEnvironmentChangesTarget(ctx context.Context, f *runExecFlags) bool {
	env := f.runConfig.EnvProvider()
	for _, name := range []string{envModelsGateway, cagentEnvModelsGateway, envDefaultModel, cagentEnvDefaultModel} {
		if value, _ := env.Get(ctx, name); value != "" {
			return true
		}
	}
	return false
}

func resumeFlagsSupported(cmd *cobra.Command) bool {
	supported := true
	check := func(flag *pflag.Flag) {
		if !flag.Changed {
			return
		}
		switch flag.Name {
		case "config-dir", "data-dir", "session", "session-db", "resume-instance":
		default:
			supported = false
		}
	}
	cmd.Flags().VisitAll(check)
	cmd.InheritedFlags().VisitAll(check)
	return supported
}

func resumeInstanceFlagsSupported(cmd *cobra.Command) bool {
	supported := true
	check := func(flag *pflag.Flag) {
		if !flag.Changed {
			return
		}
		switch flag.Name {
		case "resume-instance", "data-dir":
		default:
			supported = false
		}
	}
	cmd.Flags().VisitAll(check)
	cmd.InheritedFlags().VisitAll(check)
	return supported
}

type resumeLookup struct {
	key        string
	snapshot   tui.ProgramResumeSnapshot
	generation uint64
	force      bool
	invalidate bool
	finalClear bool
}

func writePermissionsKey(b *strings.Builder, p *session.PermissionsConfig) {
	if p == nil {
		return
	}
	for _, list := range [][]string{p.Allow, p.Ask, p.Deny} {
		b.WriteByte('\x02')
		for _, item := range list {
			b.WriteString(item)
			b.WriteByte('\x03')
		}
	}
}

func snapshotKey(command []string, instanceID string, snapshot tui.ProgramResumeSnapshot) string {
	var b strings.Builder
	b.WriteString(strings.Join(command, "\x00"))
	b.WriteByte('\x00')
	b.WriteString(instanceID)
	b.WriteByte('\x00')
	b.WriteString(strconv.Itoa(snapshot.ActiveIndex))
	for _, tab := range snapshot.Tabs {
		b.WriteByte('\x01')
		b.WriteString(tab.SessionID)
		b.WriteByte('\x00')
		b.WriteString(tab.WorkingDir)
		b.WriteByte('\x00')
		b.WriteString(string(tab.Safety))
		b.WriteByte('\x00')
		writePermissionsKey(&b, tab.Permissions)
		b.WriteByte('\x00')
		if tab.Pending {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

// update snapshots UI-owned tab state and delegates persistence and terminal I/O
// to a background worker so UI updates never block on fsync or stdout writes.
func (r *resumeReporter) update(snapshot tui.ProgramResumeSnapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil || r.closed || r.cleared {
		return
	}
	if len(snapshot.Tabs) == 0 || snapshot.ActiveIndex < 0 || snapshot.ActiveIndex >= len(snapshot.Tabs) {
		r.queueInvalidationLocked()
		return
	}
	active := snapshot.Tabs[snapshot.ActiveIndex]
	if active.Pending || active.SessionID == "" || active.Store == nil {
		r.queueInvalidationLocked()
		return
	}
	if _, ok := active.Store.(session.ResumeMetadataStore); !ok {
		r.queueInvalidationLocked()
		return
	}
	key := snapshotKey(r.command, r.instanceID, snapshot)
	if key != r.current {
		r.current = key
		r.generation++
		r.wanted = nil
	}
	job := &resumeLookup{key: key, snapshot: snapshot, generation: r.generation, force: r.force}
	r.force = false
	if r.checking {
		// Keep the latest state only; the worker never applies stale results.
		if job.generation != r.activeGeneration || job.force {
			if r.wanted != nil && !r.wanted.invalidate && r.wanted.key == job.key && r.wanted.generation == job.generation {
				job.force = job.force || r.wanted.force
			}
			r.wanted = job
		}
		return
	}
	r.startWorkerLocked(job)
}

func (r *resumeReporter) queueInvalidationLocked() {
	r.stopRetryTimerLocked()
	r.current = ""
	r.lastCheckedKey = ""
	r.generation++
	r.wanted = nil
	if !r.hasPersistedState && !r.hasTerminalReport && !r.checking {
		return
	}
	job := &resumeLookup{generation: r.generation, invalidate: true}
	if r.checking {
		r.wanted = job
		return
	}
	r.startWorkerLocked(job)
}

func (r *resumeReporter) throttleDuration() time.Duration {
	if r.throttleWindow > 0 {
		return r.throttleWindow
	}
	return defaultResumeThrottle
}

func (r *resumeReporter) stopRetryTimer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopRetryTimerLocked()
}

func (r *resumeReporter) stopRetryTimerLocked() {
	if r.retryTimer != nil {
		r.retryTimer.Stop()
		r.retryTimer = nil
	}
}

func (r *resumeReporter) scheduleThrottleRetryLocked(job *resumeLookup, delay time.Duration) {
	r.wanted = job
	if r.stopCtxCancel == nil {
		r.stopCtxCancel = context.AfterFunc(r.ctx, r.stopRetryTimer)
	}
	if r.retryTimer != nil {
		r.retryTimer.Stop()
	}
	gen := job.generation
	r.retryTimer = time.AfterFunc(delay, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.retryTimer = nil
		if r.ctx.Err() != nil || r.closed || r.cleared || r.checking || r.wanted == nil || r.wanted.generation != gen {
			return
		}
		next := r.wanted
		r.wanted = nil
		r.startWorkerLocked(next)
	})
}

func (r *resumeReporter) startWorkerLocked(job *resumeLookup) {
	if !job.invalidate {
		throttle := r.throttleDuration()
		if job.key == r.lastCheckedKey && !job.force {
			if elapsed := time.Since(r.lastCheck); elapsed < throttle {
				r.scheduleThrottleRetryLocked(job, throttle-elapsed)
				return
			}
		}
		r.stopRetryTimerLocked()
		r.lastCheck = time.Now()
		r.lastCheckedKey = job.key
	} else {
		r.stopRetryTimerLocked()
	}
	r.checking = true
	r.activeGeneration = job.generation
	r.wg.Add(1)
	go r.runWorker(job)
}

func (r *resumeReporter) resolveSnapshotTabs(snapshot tui.ProgramResumeSnapshot) ([]programresume.Tab, string, string, error) {
	if err := verifyResumeAgentFile(r.agent, r.agentCanonical); err != nil {
		return nil, "", "", err
	}
	var (
		tabs            []programresume.Tab
		activeID        string
		activeCanonical string
		seen            = make(map[string]bool, len(snapshot.Tabs))
	)
	for i, tab := range snapshot.Tabs {
		isActive := i == snapshot.ActiveIndex
		if tab.SessionID == "" || tab.Store == nil {
			if isActive {
				return nil, "", "", os.ErrInvalid
			}
			continue
		}
		reader, ok := tab.Store.(session.ResumeMetadataStore)
		if !ok {
			return nil, "", "", os.ErrInvalid
		}
		stored, err := reader.ResumeMetadata(r.ctx, tab.SessionID)
		if err != nil {
			if errors.Is(err, session.ErrNotFound) && !isActive {
				// Fresh, unpersisted background tab: omit until persisted.
				continue
			}
			return nil, "", "", err
		}
		if stored == nil || stored.ID != tab.SessionID {
			return nil, "", "", os.ErrInvalid
		}
		storedPermHash := sessionPermissionsHash(stored.ClonePermissions())
		if !tab.Pending {
			if stored.WorkingDir != tab.WorkingDir || stored.GetSafetyPolicy() != tab.Safety || storedPermHash != sessionPermissionsHash(tab.Permissions) {
				return nil, "", "", os.ErrInvalid
			}
		}
		dir, err := session.ResolveWorkingDir(r.ctx, stored, nil)
		if err != nil {
			return nil, "", "", err
		}
		canonical, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return nil, "", "", err
		}
		info, err := os.Stat(canonical)
		if err != nil || !info.IsDir() {
			return nil, "", "", os.ErrInvalid
		}
		if err := resumeWorkspacePolicy(dir, canonical); err != nil {
			return nil, "", "", err
		}
		if seen[stored.ID] {
			return nil, "", "", os.ErrInvalid
		}
		seen[stored.ID] = true
		tabs = append(tabs, programresume.Tab{
			SessionID:       stored.ID,
			WorkingDir:      dir,
			Canonical:       canonical,
			Safety:          string(stored.GetSafetyPolicy()),
			PermissionsHash: storedPermHash,
		})
		if isActive {
			activeID = stored.ID
			activeCanonical = canonical
		}
	}
	if activeID == "" || activeCanonical == "" {
		return nil, "", "", os.ErrInvalid
	}
	return tabs, activeID, activeCanonical, nil
}

func (r *resumeReporter) runWorker(job *resumeLookup) {
	defer r.wg.Done()
	for job != nil {
		r.executeJob(job)

		r.mu.Lock()
		if r.ctx.Err() != nil || r.closed || r.wanted == nil || (r.cleared && !r.wanted.finalClear) {
			r.checking = false
			r.mu.Unlock()
			return
		}
		next := r.wanted
		r.wanted = nil
		if !next.invalidate {
			throttle := r.throttleDuration()
			if next.key == r.lastCheckedKey && !next.force {
				if elapsed := time.Since(r.lastCheck); elapsed < throttle {
					r.checking = false
					r.scheduleThrottleRetryLocked(next, throttle-elapsed)
					r.mu.Unlock()
					return
				}
			}
			r.stopRetryTimerLocked()
			r.lastCheck = time.Now()
			r.lastCheckedKey = next.key
		} else {
			r.stopRetryTimerLocked()
		}
		r.activeGeneration = next.generation
		r.mu.Unlock()
		job = next
	}
}

func (r *resumeReporter) executeJob(job *resumeLookup) {
	if job.invalidate {
		r.ioMu.Lock()
		defer r.ioMu.Unlock()
		r.mu.Lock()
		if r.ctx.Err() != nil || r.closed || (!job.finalClear && (r.cleared || r.generation != job.generation)) {
			r.mu.Unlock()
			return
		}
		store := r.store
		needDelete := r.hasPersistedState
		needClear := r.hasTerminalReport
		r.mu.Unlock()
		r.performClearIO(store, needDelete, needClear)
		return
	}

	tabs, activeID, activeCanonical, err := r.resolveSnapshotTabs(job.snapshot)

	r.ioMu.Lock()
	defer r.ioMu.Unlock()

	r.mu.Lock()
	if r.ctx.Err() != nil || r.closed || r.cleared || r.current != job.key || r.generation != job.generation {
		r.mu.Unlock()
		return
	}
	if err == nil {
		for _, tab := range tabs {
			pinKey := tab.SessionID + "\x00" + tab.WorkingDir
			if pinned, ok := r.pinnedCWDs[pinKey]; ok && tab.Canonical != pinned {
				err = os.ErrInvalid
				break
			}
		}
	}
	store := r.store
	needDelete := r.hasPersistedState
	needClear := r.hasTerminalReport
	if err != nil {
		r.mu.Unlock()
		r.performClearIO(store, needDelete, needClear)
		return
	}
	state := programresume.Instance{
		Version:        programresume.Version(),
		Agent:          r.agent,
		AgentCanonical: r.agentCanonical,
		ConfigDir:      r.configDir,
		DataDir:        r.dataDir,
		SessionDB:      r.sessionDB,
		Tabs:           tabs,
		Active:         activeID,
	}
	encoded, marshalErr := json.Marshal(state)
	if marshalErr != nil {
		r.mu.Unlock()
		r.performClearIO(store, needDelete, needClear)
		return
	}
	stateJSON := string(encoded)
	if stateJSON == r.lastStateJSON && !job.force && r.last != "" {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	if store == nil {
		r.performClearIO(nil, false, needClear)
		return
	}
	if !r.pruned {
		r.pruned = true
		store.Prune(time.Now(), programresume.StaleInstanceMaxAge, r.instanceID)
	}
	if saveErr := store.Save(r.instanceID, state); saveErr != nil {
		if r.ctx.Err() == nil {
			r.performClearIO(store, needDelete, needClear)
		}
		return
	}

	r.mu.Lock()
	r.hasPersistedState = true
	r.lastStateJSON = stateJSON
	if r.ctx.Err() != nil || r.closed || r.cleared || r.generation != job.generation {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	report := programresume.Report(r.token, os.Getpid(), time.Now(), r.command, activeCanonical)
	if report == "" {
		if r.ctx.Err() == nil {
			r.performClearIO(store, true, needClear)
		}
		return
	}
	if n, writeErr := io.WriteString(r.out, report); writeErr != nil || n != len(report) {
		if r.ctx.Err() == nil {
			r.performClearIO(store, true, needClear)
		}
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.hasTerminalReport = true
	r.last = job.key
	if r.pinnedCWDs == nil {
		r.pinnedCWDs = make(map[string]string)
	}
	for _, tab := range tabs {
		r.pinnedCWDs[tab.SessionID+"\x00"+tab.WorkingDir] = tab.Canonical
	}
}

func (r *resumeReporter) resumed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.force = true
	r.generation++
}

// clear marks the reporter intentionally exited and dispatches cleanup to the
// background worker without blocking the Bubble Tea UI loop on I/O.
func (r *resumeReporter) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil || r.closed || r.cleared {
		return
	}
	r.cleared = true
	r.generation++
	r.current = ""
	r.wanted = nil
	r.stopRetryTimerLocked()
	if !r.hasPersistedState && !r.hasTerminalReport && !r.checking {
		return
	}
	job := &resumeLookup{generation: r.generation, invalidate: true, finalClear: true}
	if r.checking {
		r.wanted = job
		return
	}
	r.startWorkerLocked(job)
}

func (r *resumeReporter) performClearIO(store *programresume.InstanceStore, needDelete, needClear bool) {
	if needDelete && store != nil {
		_ = store.Delete(r.instanceID)
	}
	if needClear {
		_, _ = io.WriteString(r.out, programresume.Clear(r.token, os.Getpid(), time.Now()))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if needDelete && store != nil {
		r.hasPersistedState = false
		r.lastStateJSON = ""
	}
	if needClear {
		r.hasTerminalReport = false
		r.last = ""
	}
}

type preparedResumeInstance struct {
	state          programresume.Instance
	instanceStore  *programresume.InstanceStore
	backend        *localBackend
	initialRT      runtime.Runtime
	initialSess    *session.Session
	initialCleanup func()
	initialAppOpts []app.Opt
	extraTabs      []tui.InstanceTab
	cleanupAll     func()
}

func (f *runExecFlags) validateResumeInstanceInvocation(cmd *cobra.Command, args []string, useTUI bool) error {
	if len(args) != 0 {
		return errors.New("--resume-instance does not accept positional arguments")
	}
	if !resumeInstanceFlagsSupported(cmd) {
		return errors.New("--resume-instance cannot be combined with other run flags")
	}
	if !useTUI {
		return errors.New("--resume-instance requires an interactive terminal")
	}
	if !programresume.ValidInstanceID(f.resumeInstanceID) {
		return errors.New("invalid --resume-instance ID")
	}
	return nil
}

func (f *runExecFlags) runResumeInstance(ctx context.Context, cmd *cobra.Command, _ *cli.Printer, explicitDataDir bool) error {
	prepared, err := f.prepareResumeInstance(ctx)
	if err != nil {
		return err
	}
	defer prepared.cleanupAll()

	applyTheme(f.theme)
	tuiOptions := f.tuiOpts(nil)
	tuiOptions = append(tuiOptions, tui.WithInstanceTabs(prepared.extraTabs, prepared.state.Active))

	var reporter *resumeReporter
	token, _ := ctx.Value(resumeTokenKey{}).(string)
	if programresume.ValidToken(token) && resumeTTYCheck() {
		if executable, execErr := os.Executable(); execErr == nil && filepath.IsAbs(executable) {
			reporter = &resumeReporter{
				ctx:               ctx,
				token:             token,
				instanceID:        f.resumeInstanceID,
				command:           buildResumeCommand(executable, prepared.state.DataDir, explicitDataDir, f.resumeInstanceID),
				agent:             prepared.state.Agent,
				agentCanonical:    prepared.state.AgentCanonical,
				configDir:         prepared.state.ConfigDir,
				dataDir:           prepared.state.DataDir,
				sessionDB:         prepared.state.SessionDB,
				store:             prepared.instanceStore,
				out:               os.Stdout,
				hasPersistedState: true,
				hasTerminalReport: true,
			}
			tuiOptions = append(tuiOptions, tui.WithProgramResume(reporter.update, reporter.clear, reporter.resumed))
		}
	}
	if reporter == nil {
		_ = prepared.instanceStore.Close()
	} else {
		defer reporter.closeStore()
	}

	_ = cmd
	return runTUI(ctx, prepared.initialRT, prepared.initialSess, prepared.backend.Spawner(prepared.initialRT), prepared.initialCleanup, tuiOptions, prepared.initialAppOpts...)
}

func (f *runExecFlags) prepareResumeInstance(ctx context.Context) (*preparedResumeInstance, error) {
	absDataDir, err := filepath.Abs(paths.GetDataDir())
	if err != nil {
		return nil, fmt.Errorf("resume data directory: %w", err)
	}
	instStore, err := programresume.OpenExistingInstanceStore(absDataDir)
	if err != nil {
		return nil, fmt.Errorf("opening resume instance store: %w", err)
	}
	closeInstStore := true
	defer func() {
		if closeInstStore {
			_ = instStore.Close()
		}
	}()

	state, err := instStore.Load(f.resumeInstanceID)
	if err != nil {
		return nil, fmt.Errorf("loading resume instance: %w", err)
	}
	if !sameResumeDirectory(state.DataDir, absDataDir) {
		return nil, errors.New("resume instance data directory mismatch")
	}
	if err := verifyResumeAgentFile(state.Agent, state.AgentCanonical); err != nil {
		return nil, err
	}

	// Restore config directory from the verified instance BEFORE loading user
	// config, env providers, hooks, permissions, or model gateway defaults.
	paths.SetConfigDir(state.ConfigDir)
	f.runConfig = config.RuntimeConfig{
		ModelsDevFallback:   f.runConfig.ModelsDevFallback,
		EnvProviderOverride: f.runConfig.EnvProviderOverride,
		EnvProviderForTests: f.runConfig.EnvProviderForTests,
	}
	if resumeEnvironmentChangesTarget(ctx, f) {
		return nil, errors.New("--resume-instance cannot run with model or models gateway environment overrides")
	}
	userCfg, err := userconfig.Load()
	if err != nil {
		return nil, fmt.Errorf("loading user config: %w", err)
	}
	f.runConfig.ModelsGateway = canonize(userCfg.ModelsGateway)
	if userCfg.DefaultModel != nil {
		f.runConfig.DefaultModel = &userCfg.DefaultModel.ModelConfig
	} else {
		f.runConfig.DefaultModel = nil
	}
	f.runConfig.Providers = userCfg.GetProviders()

	userSettings := userCfg.GetSettings()
	f.applyUserSettings(ctx, userSettings)
	if f.lean {
		return nil, errors.New("--resume-instance is not supported in lean mode")
	}
	f.runConfig.GlobalHooks, err = resumeHooks()
	if err != nil {
		return nil, fmt.Errorf("resume security preflight: %w", err)
	}
	if userSettings.Permissions != nil {
		f.globalPermissions = permissions.NewChecker(userSettings.Permissions)
	} else {
		f.globalPermissions = nil
	}

	f.sessionDB = state.SessionDB
	agentSource := hcl.NewSource(config.NewFileSource(state.Agent))
	agentCfg, err := config.Load(ctx, agentSource, config.WithVersions(legacy.Register))
	if err != nil {
		return nil, fmt.Errorf("loading resume agent config: %w", err)
	}
	if agentCfg.Runtime != nil && agentCfg.Runtime.Sandbox {
		return nil, errors.New("--resume-instance cannot resume an agent configured with runtime.sandbox")
	}
	b := &localBackend{flags: f, agentSource: agentSource}
	closeBackend := true
	defer func() {
		if closeBackend {
			_ = b.Close()
		}
	}()

	sessStore, err := b.sessionStore(ctx, b.CreateSessionRequest(""))
	if err != nil {
		return nil, err
	}
	reader, ok := sessStore.(session.ResumeMetadataStore)
	if !ok {
		return nil, errors.New("resume session metadata store unavailable")
	}
	if err := preflightInstance(ctx, state, reader); err != nil {
		return nil, fmt.Errorf("resume preflight: %w", err)
	}

	var (
		cleanups       []func()
		initialRT      runtime.Runtime
		initialSess    *session.Session
		initialCleanup func()
		initialAppOpts []app.Opt
		extraTabs      []tui.InstanceTab
	)
	runCleanups := func() {
		for _, cleanup := range slices.Backward(cleanups) {
			cleanup()
		}
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			runCleanups()
		}
	}()

	for i, tab := range state.Tabs {
		rt, sess, ctrl, tabCleanup, err := f.createInstanceTabRuntimeAndSession(ctx, agentSource, sessStore, tab)
		if err != nil {
			return nil, fmt.Errorf("restoring instance tab %q: %w", tab.SessionID, err)
		}
		var once sync.Once
		idempotentCleanup := func() { once.Do(tabCleanup) }
		cleanups = append(cleanups, idempotentCleanup)

		if i == 0 {
			f.runConfig.WorkingDir = tab.WorkingDir
			f.snapshotController = ctrl
			initialRT = rt
			initialSess = sess
			initialCleanup = idempotentCleanup
			if ctrl != nil {
				initialAppOpts = append(initialAppOpts, app.WithSnapshotController(ctrl))
			}
			if coordinatorOpt := f.recallCoordinatorOpt(ctx, rt, sess); coordinatorOpt != nil {
				initialAppOpts = append(initialAppOpts, coordinatorOpt)
			}
			continue
		}

		var tabAppOpts []app.Opt
		if gen := rt.TitleGenerator(ctx); gen != nil {
			tabAppOpts = append(tabAppOpts, app.WithTitleGenerator(gen))
		}
		if ctrl != nil {
			tabAppOpts = append(tabAppOpts, app.WithSnapshotController(ctrl))
		}
		if coordinatorOpt := f.recallCoordinatorOpt(ctx, rt, sess); coordinatorOpt != nil {
			tabAppOpts = append(tabAppOpts, coordinatorOpt)
		}
		extraTabs = append(extraTabs, tui.InstanceTab{
			App:        app.New(ctx, rt, sess, tabAppOpts...),
			Session:    sess,
			WorkingDir: tab.WorkingDir,
			Cleanup:    idempotentCleanup,
		})
	}

	cleanupOnErr = false
	closeBackend = false
	closeInstStore = false
	return &preparedResumeInstance{
		state:          state,
		instanceStore:  instStore,
		backend:        b,
		initialRT:      initialRT,
		initialSess:    initialSess,
		initialCleanup: initialCleanup,
		initialAppOpts: initialAppOpts,
		extraTabs:      extraTabs,
		cleanupAll: func() {
			runCleanups()
			if err := b.Close(); err != nil {
				slog.ErrorContext(ctx, "Failed to close backend", "error", err)
			}
		},
	}, nil
}

func (f *runExecFlags) createInstanceTabRuntimeAndSession(
	ctx context.Context,
	agentSource config.Source,
	sessStore session.Store,
	tab programresume.Tab,
) (runtime.Runtime, *session.Session, builtins.SnapshotController, func(), error) {
	// Load the exact persisted session directly by ID (never ResolveSessionID)
	// so arbitrary explicit IDs like "-1" are never treated as relative offsets.
	sess, err := sessStore.GetSession(ctx, tab.SessionID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if sess == nil || sess.ID != tab.SessionID || sess.WorkingDir != tab.WorkingDir || string(sess.GetSafetyPolicy()) != tab.Safety {
		return nil, nil, nil, nil, errors.New("session metadata changed during restore")
	}
	if sessionPermissionsHash(sess.ClonePermissions()) != tab.PermissionsHash {
		return nil, nil, nil, nil, errors.New("session permissions changed during restore")
	}
	canonical, err := filepath.EvalSymlinks(tab.WorkingDir)
	if err != nil || canonical != tab.Canonical {
		return nil, nil, nil, nil, errors.New("workspace changed during restore")
	}
	if err := resumeWorkspacePolicy(tab.WorkingDir, canonical); err != nil {
		return nil, nil, nil, nil, err
	}

	runConfigCopy := f.runConfig.Clone()
	runConfigCopy.WorkingDir = tab.WorkingDir

	loadReq := f.loadTeamRequest(agentSource)
	loadReq.RunConfig = runConfigCopy
	loadResult, err := f.loadAgentFrom(ctx, loadReq)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	rt, ctrl, err := f.buildInstanceTabRuntime(ctx, loadResult, runConfigCopy, sessStore, sess)
	if err != nil {
		stopToolSets(ctx, loadResult.Team)
		return nil, nil, nil, nil, err
	}
	cleanup := func() {
		stopToolSets(ctx, loadResult.Team)
		if err := rt.Close(); err != nil {
			slog.ErrorContext(ctx, "Failed to close runtime", "error", err)
		}
	}
	return rt, sess, ctrl, cleanup, nil
}

func (f *runExecFlags) buildInstanceTabRuntime(
	ctx context.Context,
	loadResult *teamloader.LoadResult,
	runConfigCopy *config.RuntimeConfig,
	sessStore session.Store,
	sess *session.Session,
) (runtime.Runtime, builtins.SnapshotController, error) {
	t := loadResult.Team
	if f.globalPermissions != nil && !f.globalPermissions.IsEmpty() {
		t.SetPermissions(permissions.Merge(t.Permissions(), f.globalPermissions))
	}
	if ignoreRules := permissions.FromAgentsIgnore(runConfigCopy.WorkingDir); ignoreRules != nil {
		t.SetPermissions(permissions.Merge(t.Permissions(), ignoreRules))
	}

	agt, err := t.AgentOrDefault(f.agentName)
	if err != nil {
		return nil, nil, err
	}
	rtOpts, ctrl, err := f.builtinRuntimeOpts()
	if err != nil {
		return nil, nil, err
	}
	runtimeOpts := append(f.runtimeOpts(loadResult, runConfigCopy, sessStore, agt.Name()), rtOpts...)
	localRt, err := runtime.New(ctx, t, runtimeOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("creating runtime: %w", err)
	}

	sess.HideToolResults = f.hideToolResults
	if overrides, _ := sess.ModelStateSnapshot(); len(overrides) > 0 && localRt.SupportsModelSwitching() {
		for agentName, modelRef := range overrides {
			if err := localRt.SetAgentModel(ctx, agentName, modelRef); err != nil {
				slog.WarnContext(ctx, "Failed to apply stored model override", "agent", agentName, "model", modelRef, "error", err)
			}
		}
	}
	return localRt, ctrl, nil
}
