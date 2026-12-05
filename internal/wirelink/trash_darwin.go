//go:build darwin

package wirelink

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const finderTrashTimeout = 8 * time.Second

// MoveToTrash safely moves a file or directory into the macOS Finder Trash
// (falling back to ~/.Trash with collision-safe naming in headless/sandboxed runs).
// It NEVER permanently deletes user data with os.RemoveAll.
func MoveToTrash(absPath string) error {
	absPath = filepath.Clean(absPath)
	if !filepath.IsAbs(absPath) {
		return errors.New("trash path must be absolute")
	}
	if _, err := os.Lstat(absPath); err != nil {
		return err
	}
	// Try native Finder Trash first with a bounded timeout so a hung Finder or
	// Automation prompt can never block the goroutine indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), finderTrashTimeout)
	cmd := exec.CommandContext(ctx, "osascript", "-e", `on run argv
		tell application "Finder" to delete POSIX file (item 1 of argv)
	end run`, absPath)
	err := cmd.Run()
	cancel()
	if err == nil {
		return nil
	}
	// Headless / sandbox fallback: move cleanly into ~/.Trash with timestamp suffix if needed.
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("无法移入废纸篓：%w", err)
	}
	trashDir := filepath.Join(home, ".Trash")
	if err := os.MkdirAll(trashDir, 0o700); err != nil {
		return fmt.Errorf("无法访问废纸篓目录：%w", err)
	}
	base := filepath.Base(absPath)
	dest := filepath.Join(trashDir, base)
	if _, err := os.Lstat(dest); err == nil {
		ext := filepath.Ext(base)
		stem := base[:len(base)-len(ext)]
		dest = filepath.Join(trashDir, fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext))
	}
	if err := os.Rename(absPath, dest); err != nil {
		return fmt.Errorf("移入废纸篓失败：%w", err)
	}
	return nil
}
