package programresume

import (
	"encoding/binary"
	"errors"
)

const (
	posixACLXattrVersion = 2
	posixACLHeaderSize   = 4
	posixACLEntrySize    = 8

	posixACLTagUserObj  = 0x01
	posixACLTagUser     = 0x02
	posixACLTagGroupObj = 0x04
	posixACLTagGroup    = 0x08
	posixACLTagMask     = 0x10
	posixACLTagOther    = 0x20

	posixACLWrite = 0x02
	posixACLAll   = 0x07
)

// verifyPOSIXAccessACL validates a Linux system.posix_acl_access xattr payload.
// Ancestors (private=false) reject any write permission granted to non-root,
// non-euid users/groups/other; private directories and files (private=true)
// reject any read, write, or execute permission granted to non-root, non-euid
// principals. Malformed or unrecognized ACLs fail closed.
func verifyPOSIXAccessACL(data []byte, euid int64, private bool) error {
	if len(data) < posixACLHeaderSize+3*posixACLEntrySize || (len(data)-posixACLHeaderSize)%posixACLEntrySize != 0 {
		return errors.New("instance path ACL cannot be verified as private")
	}
	if binary.LittleEndian.Uint32(data[:posixACLHeaderSize]) != posixACLXattrVersion {
		return errors.New("instance path ACL cannot be verified as private")
	}

	var (
		hasUserObj  bool
		hasGroupObj bool
		hasOther    bool
		hasMask     bool
		needsMask   bool
		mask        uint16 = posixACLAll
	)
	for off := posixACLHeaderSize; off < len(data); off += posixACLEntrySize {
		tag := binary.LittleEndian.Uint16(data[off : off+2])
		perm := binary.LittleEndian.Uint16(data[off+2 : off+4])
		if perm&^posixACLAll != 0 {
			return errors.New("instance path ACL cannot be verified as private")
		}
		switch tag {
		case posixACLTagUserObj:
			if hasUserObj {
				return errors.New("instance path ACL cannot be verified as private")
			}
			hasUserObj = true
		case posixACLTagGroupObj:
			if hasGroupObj {
				return errors.New("instance path ACL cannot be verified as private")
			}
			hasGroupObj = true
		case posixACLTagOther:
			if hasOther {
				return errors.New("instance path ACL cannot be verified as private")
			}
			hasOther = true
		case posixACLTagMask:
			if hasMask {
				return errors.New("instance path ACL cannot be verified as private")
			}
			hasMask = true
			mask = perm
		case posixACLTagUser, posixACLTagGroup:
			needsMask = true
		default:
			return errors.New("instance path ACL cannot be verified as private")
		}
	}
	if !hasUserObj || !hasGroupObj || !hasOther || (needsMask && !hasMask) {
		return errors.New("instance path ACL cannot be verified as private")
	}

	forbidden := uint16(posixACLWrite)
	if private {
		forbidden = posixACLAll
	}
	for off := posixACLHeaderSize; off < len(data); off += posixACLEntrySize {
		tag := binary.LittleEndian.Uint16(data[off : off+2])
		perm := binary.LittleEndian.Uint16(data[off+2 : off+4])
		id := binary.LittleEndian.Uint32(data[off+4 : off+8])
		switch tag {
		case posixACLTagUserObj, posixACLTagMask:
		case posixACLTagUser:
			if id == 0 || int64(id) == euid {
				continue
			}
			if (perm&mask)&forbidden != 0 {
				return errors.New("instance path has granting ACL")
			}
		case posixACLTagGroupObj, posixACLTagGroup:
			if (perm&mask)&forbidden != 0 {
				return errors.New("instance path has granting ACL")
			}
		case posixACLTagOther:
			if perm&forbidden != 0 {
				return errors.New("instance path has granting ACL")
			}
		}
	}
	return nil
}
