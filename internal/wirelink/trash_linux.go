//go:build !darwin && !windows

package wirelink

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MoveToTrash moves a file or directory into the Freedesktop user Trash directory
// together with its .trashinfo metadata so desktop file managers can restore it.
func MoveToTrash(absPath string) error {
	absPath = filepath.Clean(absPath)
	if !filepath.IsAbs(absPath) {
		return errors.New("trash path must be absolute")
	}
	if _, err := os.Lstat(absPath); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	trashBase := filepath.Join(home, ".local", "share", "Trash")
	trashFiles := filepath.Join(trashBase, "files")
	trashInfo := filepath.Join(trashBase, "info")
	if err := os.MkdirAll(trashFiles, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(trashInfo, 0o700); err != nil {
		return err
	}
	base := filepath.Base(absPath)
	name := base
	dest := filepath.Join(trashFiles, name)
	if _, err := os.Lstat(dest); err == nil {
		ext := filepath.Ext(base)
		stem := base[:len(base)-len(ext)]
		name = fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext)
		dest = filepath.Join(trashFiles, name)
	}
	infoPath := filepath.Join(trashInfo, name+".trashinfo")
	infoContent := fmt.Sprintf("[Trash Info]\nPath=%s\nDeletionDate=%s\n",
		encodeTrashPath(absPath), time.Now().Format("2006-01-02T15:04:05"))
	if err := os.WriteFile(infoPath, []byte(infoContent), 0o600); err != nil {
		return fmt.Errorf("写入回收站元数据失败：%w", err)
	}
	if err := os.Rename(absPath, dest); err != nil {
		_ = os.Remove(infoPath)
		return fmt.Errorf("移入回收站失败：%w", err)
	}
	return nil
}

func encodeTrashPath(absPath string) string {
	parts := strings.Split(absPath, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
