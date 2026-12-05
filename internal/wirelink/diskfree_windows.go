//go:build windows

package wirelink

import "golang.org/x/sys/windows"

// DiskSpace returns available and total bytes on the volume containing path.
func DiskSpace(path string) (freeBytes, totalBytes uint64) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &avail, &total, &free); err != nil {
		return 0, 0
	}
	return avail, total
}
