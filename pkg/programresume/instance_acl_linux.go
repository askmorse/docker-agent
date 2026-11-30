//go:build linux

package programresume

import (
	"errors"

	"golang.org/x/sys/unix"
)

const dirTraverseOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func verifyNoGrantingACL(fd int) error {
	for _, attr := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, err := unix.Fgetxattr(fd, attr, nil)
		switch {
		case err == nil:
			return errors.New("instance path has extended ACL")
		case errors.Is(err, unix.ENODATA):
			continue
		case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOTSUP):
			// When a local POSIX filesystem disables POSIX ACL xattrs,
			// standard owner/mode bits are authoritative. Fail closed on
			// network or FUSE filesystems that may enforce non-POSIX ACLs.
			if err := verifyLocalPOSIXModeFS(fd); err != nil {
				return err
			}
		default:
			return errors.New("instance path ACL cannot be verified as private")
		}
	}
	if _, err := unix.Fgetxattr(fd, "system.nfs4_acl", nil); err == nil {
		return errors.New("instance path has extended ACL")
	}
	return nil
}

func verifyLocalPOSIXModeFS(fd int) error {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return errors.New("instance path ACL cannot be verified as private")
	}
	switch uint64(st.Type) {
	case uint64(unix.TMPFS_MAGIC),
		uint64(unix.EXT4_SUPER_MAGIC),
		uint64(unix.XFS_SUPER_MAGIC),
		uint64(unix.BTRFS_SUPER_MAGIC),
		uint64(unix.OVERLAYFS_SUPER_MAGIC),
		uint64(unix.F2FS_SUPER_MAGIC),
		uint64(unix.RAMFS_MAGIC):
		return nil
	default:
		return errors.New("instance path ACL cannot be verified as private")
	}
}
