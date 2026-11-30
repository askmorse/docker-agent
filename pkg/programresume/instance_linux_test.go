//go:build linux

package programresume

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestInstanceStoreRejectsLinuxExtendedACL(t *testing.T) {
	base := testInstanceDataDir(t)
	child := filepath.Join(base, "data")
	require.NoError(t, os.Mkdir(child, 0o700))

	// Extended POSIX ACL granting uid 1 rwx access despite 0700 mode bits.
	acl := []byte{
		2, 0, 0, 0,
		1, 0, 7, 0, 255, 255, 255, 255,
		2, 0, 7, 0, 1, 0, 0, 0,
		4, 0, 0, 0, 255, 255, 255, 255,
		16, 0, 7, 0, 255, 255, 255, 255,
		32, 0, 0, 0, 255, 255, 255, 255,
	}
	if err := unix.Setxattr(child, "system.posix_acl_access", acl, 0); err != nil {
		t.Skipf("ACLs unavailable: %v", err)
	}
	_, err := OpenInstanceStore(child)
	require.Error(t, err)
}
