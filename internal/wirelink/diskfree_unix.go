//go:build !windows

package wirelink

import "golang.org/x/sys/unix"

// DiskSpace returns available and total bytes on the filesystem containing path.
func DiskSpace(path string) (freeBytes, totalBytes uint64) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	return st.Bavail * bsize, st.Blocks * bsize
}
