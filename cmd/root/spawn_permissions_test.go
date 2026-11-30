package root

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/docker-agent/pkg/config"
	"github.com/docker/docker-agent/pkg/permissions"
	"github.com/docker/docker-agent/pkg/runtime"
	"github.com/docker/docker-agent/pkg/session"
)

func TestSessionSpawnerUsesSpawnWorkspaceIgnoreAndGlobalPermissions(t *testing.T) {
	f, _ := newCLIRuntimeConfig(t)
	initial, spawned := f.runConfig.WorkingDir, t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(initial, ".agentsignore"), []byte("initial-secret\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(spawned, ".agentsignore"), []byte("spawned-secret\n"), 0o600))
	f.globalPermissions = permissions.NewCheckerFromRules([]string{"read_file"}, nil, []string{"shell"})
	store := session.NewInMemorySessionStore()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	source := config.NewBytesSource("agent.yaml", []byte(fmt.Sprintf(cliRuntimeConfigYAML, f.runConfig.ModelsGateway)))
	a, sess, cleanup, err := f.createSessionSpawner(source, store)(t.Context(), spawned)
	require.NoError(t, err)
	t.Cleanup(cleanup)
	assert.Equal(t, spawned, sess.WorkingDir)
	info := a.PermissionsInfo()
	require.NotNil(t, info)
	checker := permissions.NewCheckerFromRules(info.Allow, info.Ask, info.Deny)
	assert.Equal(t, permissions.Deny, checker.CheckWithArgs("read_file", map[string]any{"path": "spawned-secret"}))
	assert.Equal(t, permissions.Allow, checker.CheckWithArgs("read_file", map[string]any{"path": "initial-secret"}))
	assert.Equal(t, permissions.Deny, checker.Check("shell"))
}

func TestInitialAndSpawnedRuntimeUseTheirWorkspaceIgnore(t *testing.T) {
	f, _ := newCLIRuntimeConfig(t)
	initial, spawned := f.runConfig.WorkingDir, t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(initial, ".agentsignore"), []byte("initial-secret\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(spawned, ".agentsignore"), []byte("spawned-secret\n"), 0o600))
	store := session.NewInMemorySessionStore()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	yaml := fmt.Sprintf(cliRuntimeConfigYAML, f.runConfig.ModelsGateway)
	loaded := loadCLIRuntimeConfig(t, f, yaml)
	rt, _, err := f.createLocalRuntimeAndSession(t.Context(), loaded, runtime.CreateSessionRequest{WorkingDir: initial}, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rt.Close()) })
	first := rt.PermissionsInfo()
	require.NotNil(t, first)
	firstChecker := permissions.NewCheckerFromRules(first.Allow, first.Ask, first.Deny)
	assert.Equal(t, permissions.Deny, firstChecker.CheckWithArgs("read_file", map[string]any{"path": "initial-secret"}))
	assert.NotEqual(t, permissions.Deny, firstChecker.CheckWithArgs("read_file", map[string]any{"path": "spawned-secret"}))
	a, _, cleanup, err := f.createSessionSpawner(config.NewBytesSource("agent.yaml", []byte(yaml)), store)(t.Context(), spawned)
	require.NoError(t, err)
	t.Cleanup(cleanup)
	second := a.PermissionsInfo()
	require.NotNil(t, second)
	secondChecker := permissions.NewCheckerFromRules(second.Allow, second.Ask, second.Deny)
	assert.Equal(t, permissions.Deny, secondChecker.CheckWithArgs("read_file", map[string]any{"path": "spawned-secret"}))
	assert.NotEqual(t, permissions.Deny, secondChecker.CheckWithArgs("read_file", map[string]any{"path": "initial-secret"}))
}
