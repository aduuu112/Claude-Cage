//go:build windows

package wirelink

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32             = windows.NewLazySystemDLL("shell32.dll")
	procSHFileOperation = shell32.NewProc("SHFileOperationW")
)

const (
	foDelete          = 0x0003
	fofSilent         = 0x0004
	fofNoConfirmation = 0x0010
	fofAllowUndo      = 0x0040
	fofNoErrorUI      = 0x0400
)

type shFileOpStruct struct {
	hwnd                  uintptr
	wFunc                 uint32
	pFrom                 *uint16
	pTo                   *uint16
	fFlags                uint16
	fAnyOperationsAborted int32
	hNameMappings         uintptr
	lpszProgressTitle     *uint16
}

// MoveToTrash safely moves a file or directory to the Windows Recycle Bin via
// SHFileOperationW (FOF_ALLOWUNDO). Never permanently unlinks user data.
func MoveToTrash(absPath string) error {
	absPath = filepath.Clean(absPath)
	if !filepath.IsAbs(absPath) {
		return errors.New("trash path must be absolute")
	}
	if _, err := os.Lstat(absPath); err != nil {
		return err
	}
	// pFrom must be double-NUL terminated UTF-16.
	u16, err := syscall.UTF16FromString(absPath)
	if err != nil {
		return err
	}
	u16 = append(u16, 0)
	op := shFileOpStruct{
		wFunc:  foDelete,
		pFrom:  &u16[0],
		fFlags: fofAllowUndo | fofNoConfirmation | fofSilent | fofNoErrorUI,
	}
	ret, _, _ := procSHFileOperation.Call(uintptr(unsafe.Pointer(&op)))
	runtime.KeepAlive(u16)
	runtime.KeepAlive(&op)
	if ret != 0 || op.fAnyOperationsAborted != 0 {
		return fmt.Errorf("移入 Windows 回收站失败（错误码 %d）", ret)
	}
	return nil
}
