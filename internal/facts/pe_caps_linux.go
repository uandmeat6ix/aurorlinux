//go:build linux

package facts

import (
	"encoding/binary"
	"syscall"
)

// fileCaps decodes the security.capability xattr (struct vfs_cap_data):
// magic_etc, permitted[0], inheritable[0], permitted[1], inheritable[1] [, rootid].
func fileCaps(path string) (perm uint64, effective bool, ok bool) {
	buf := make([]byte, 32)
	n, err := syscall.Getxattr(path, "security.capability", buf)
	if err != nil || n < 12 {
		return 0, false, false
	}
	magic := binary.LittleEndian.Uint32(buf[0:4])
	perm = uint64(binary.LittleEndian.Uint32(buf[4:8]))
	if n >= 20 {
		perm |= uint64(binary.LittleEndian.Uint32(buf[12:16])) << 32
	}
	return perm, magic&0x1 != 0, true
}
