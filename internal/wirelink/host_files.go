package wirelink

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	transferBufSize    = 256 << 10 // 256 KiB streaming buffer (constant low RAM even for 50GB+ files)
	partSuffix         = ".cage-part"
	maxRelativePathLen = 2048
)

var (
	transferIDPattern = regexp.MustCompile(`^[a-f0-9]{16,64}$`)
	sha256HexPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	winReservedNames  = map[string]bool{
		"CON": true, "PRN": true, "AUX": true, "NUL": true,
		"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
		"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	}
)

// FileEntry describes a file or subdirectory inside an authorized TransferRoot.
type FileEntry struct {
	Name    string `json:"name"`
	RelPath string `json:"rel_path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

// FileStat describes a file or recursive directory summary for preflight checks.
type FileStat struct {
	RelPath    string `json:"rel_path"`
	IsDir      bool   `json:"is_dir"`
	TotalBytes int64  `json:"total_bytes"`
	FileCount  int    `json:"file_count"`
}

// CleanRelPath validates a forward-slash relative path inside an authorized root,
// rejecting absolute paths, "..", NUL bytes, and drive prefixes.
func CleanRelPath(raw string) (string, error) {
	if len(raw) > maxRelativePathLen {
		return "", errors.New("路径过长")
	}
	if strings.ContainsRune(raw, 0) || strings.Contains(raw, `\`) {
		return "", errors.New("路径包含非法字符")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == "/" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", errors.New("拒绝绝对路径访问")
	}
	parts := strings.Split(trimmed, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", errors.New("拒绝越界路径（..）")
		}
		if strings.HasSuffix(seg, partSuffix) {
			return "", errors.New("拒绝访问临时传输文件")
		}
		out = append(out, seg)
	}
	return strings.Join(out, "/"), nil
}

// ValidateCrossPlatformPath checks every path segment for Windows-incompatible
// characters/reserved device names when writing to a Windows target (FT-08).
func ValidateCrossPlatformPath(relPath, targetOS string) error {
	if targetOS != "windows" {
		return nil
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == "" {
			continue
		}
		if strings.ContainsAny(seg, `<>:"|?*`) {
			return fmt.Errorf("文件名 %q 包含 Windows 不允许的字符（< > : \" | ? *），请重命名后再传输", seg)
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return fmt.Errorf("文件名 %q 以空格或点号结尾，Windows 不支持，请重命名后再传输", seg)
		}
		upper := strings.ToUpper(seg)
		if dot := strings.IndexByte(upper, '.'); dot >= 0 {
			upper = upper[:dot]
		}
		if winReservedNames[upper] {
			return fmt.Errorf("文件名 %q 为 Windows 保留设备名，请重命名后再传输", seg)
		}
	}
	return nil
}

// ListEntriesInRoot safely lists entries inside root.Path/relPath using os.OpenRoot.
func ListEntriesInRoot(root TransferRoot, relPath string) ([]FileEntry, error) {
	rel, err := CleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		return nil, errors.New("无法打开授权目录")
	}
	defer osRoot.Close()

	target := "."
	if rel != "" {
		target = filepath.FromSlash(rel)
	}
	dirFile, err := osRoot.Open(target)
	if err != nil {
		return nil, errors.New("目录不存在或无权限访问")
	}
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]FileEntry, 0, len(entries))
	for _, de := range entries {
		name := de.Name()
		if name == ".DS_Store" || strings.HasSuffix(name, partSuffix) {
			continue
		}
		// Skip symlinks so external targets can never be exposed or traversed (FT-02).
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		childRel := name
		if rel != "" {
			childRel = rel + "/" + name
		}
		info, ierr := osRoot.Stat(filepath.FromSlash(childRel))
		if ierr != nil {
			continue
		}
		size := info.Size()
		if info.IsDir() {
			size = 0
		}
		out = append(out, FileEntry{
			Name:    name,
			RelPath: childRel,
			IsDir:   info.IsDir(),
			Size:    size,
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// StatInRoot calculates file or recursive directory byte count & file count inside os.OpenRoot.
func StatInRoot(root TransferRoot, relPath string) (FileStat, error) {
	rel, err := CleanRelPath(relPath)
	if err != nil {
		return FileStat{}, err
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		return FileStat{}, errors.New("无法打开授权目录")
	}
	defer osRoot.Close()

	target := "."
	if rel != "" {
		target = filepath.FromSlash(rel)
	}
	info, err := osRoot.Lstat(target)
	if err != nil {
		return FileStat{}, errors.New("文件或目录不存在")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return FileStat{}, errors.New("禁止访问符号链接")
	}
	if !info.IsDir() {
		return FileStat{RelPath: rel, IsDir: false, TotalBytes: info.Size(), FileCount: 1}, nil
	}
	var total int64
	var count int
	err = fs.WalkDir(osRoot.FS(), filepath.ToSlash(target), func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || strings.HasSuffix(d.Name(), partSuffix) || d.Name() == ".DS_Store" {
			return nil
		}
		fi, ferr := d.Info()
		if ferr == nil {
			total += fi.Size()
			count++
		}
		return nil
	})
	if err != nil {
		return FileStat{}, err
	}
	return FileStat{RelPath: rel, IsDir: true, TotalBytes: total, FileCount: count}, nil
}

// HashFileInRoot streams SHA-256 of a regular file inside os.OpenRoot.
func HashFileInRoot(root TransferRoot, relPath string) (string, int64, error) {
	rel, err := CleanRelPath(relPath)
	if err != nil || rel == "" {
		return "", 0, errors.New("文件路径无效")
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		return "", 0, errors.New("无法打开授权目录")
	}
	defer osRoot.Close()

	target := filepath.FromSlash(rel)
	info, err := osRoot.Lstat(target)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", 0, errors.New("仅支持校验普通文件")
	}
	f, err := osRoot.Open(target)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, transferBufSize)
	n, err := io.CopyBuffer(h, f, buf)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// SafeTrashInRoot verifies the path lies inside root via os.OpenRoot (rejecting symlinks/escapes)
// and moves it safely into the OS Trash / Recycle Bin.
func SafeTrashInRoot(root TransferRoot, relPath, expectedSHA256 string) error {
	if !root.Writable {
		return errors.New("该目录为只读授权，不允许归档移除")
	}
	rel, err := CleanRelPath(relPath)
	if err != nil || rel == "" {
		return errors.New("禁止移除授权根目录本身")
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		return errors.New("无法打开授权目录")
	}
	defer osRoot.Close()

	target := filepath.FromSlash(rel)
	info, err := osRoot.Lstat(target)
	if err != nil {
		return errors.New("待归档文件不存在")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("禁止移除符号链接")
	}
	if expectedSHA256 != "" && !info.IsDir() {
		got, _, herr := HashFileInRoot(root, rel)
		if herr != nil || !EqualSecret(got, strings.ToLower(expectedSHA256)) {
			return errors.New("源文件哈希已变化，为保护数据已中止移除")
		}
	}
	absTarget := filepath.Join(root.Path, target)
	return MoveToTrash(absTarget)
}

// RemoveEmptyDirInRoot removes empty subdirectories bottom-up starting at relPath
// inside os.OpenRoot. Non-empty directories (e.g., if a user added a new file
// during a transfer) are preserved safely untouched.
func RemoveEmptyDirInRoot(root TransferRoot, relPath string) error {
	if !root.Writable {
		return errors.New("该目录为只读授权，不允许清理目录")
	}
	rel, err := CleanRelPath(relPath)
	if err != nil || rel == "" {
		return errors.New("禁止移除授权根目录本身")
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		return errors.New("无法打开授权目录")
	}
	defer osRoot.Close()

	target := filepath.FromSlash(rel)
	info, err := osRoot.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil
	}
	var dirs []string
	_ = fs.WalkDir(osRoot.FS(), filepath.ToSlash(target), func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d == nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	// Remove deepest directories first; osRoot.Remove fails safely on non-empty dirs.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = osRoot.Remove(filepath.FromSlash(dirs[i]))
	}
	return nil
}

func partRelPath(rel, transferID string) string {
	parentRel := path.Dir(rel)
	partName := "." + path.Base(rel) + "." + transferID + partSuffix
	if parentRel != "." && parentRel != "" {
		return parentRel + "/" + partName
	}
	return partName
}

func (h *HostServer) handleFiles(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	switch {
	case r.Method == http.MethodGet && sub == "roots":
		roots, err := h.fileRoots.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"os":        runtime.GOOS,
			"host_name": h.hostName(),
			"roots":     roots,
		})

	case r.Method == http.MethodGet && sub == "list":
		root, err := h.fileRoots.Get(r.URL.Query().Get("root"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		entries, err := ListEntriesInRoot(root, r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		freeBytes, totalBytes := DiskSpace(root.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"root":        root,
			"free_bytes":  freeBytes,
			"total_bytes": totalBytes,
			"entries":     entries,
		})

	case r.Method == http.MethodGet && sub == "stat":
		root, err := h.fileRoots.Get(r.URL.Query().Get("root"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		st, err := StatInRoot(root, r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)

	case r.Method == http.MethodGet && sub == "hash":
		root, err := h.fileRoots.Get(r.URL.Query().Get("root"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		sum, size, err := HashFileInRoot(root, r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sha256": sum, "size": size})

	case r.Method == http.MethodGet && sub == "download":
		h.handleFileDownload(w, r)

	case r.Method == http.MethodPost && sub == "upload":
		h.handleFileUpload(w, r)

	case (r.Method == http.MethodGet || r.Method == http.MethodDelete) && sub == "part":
		h.handleFilePart(w, r)

	case r.Method == http.MethodPost && sub == "rmdir-empty":
		var in struct {
			Root string `json:"root"`
			Path string `json:"path"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		root, err := h.fileRoots.Get(in.Root)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		if err := RemoveEmptyDirInRoot(root, in.Path); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	case r.Method == http.MethodPost && sub == "mkdir":
		var in struct {
			Root string `json:"root"`
			Path string `json:"path"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		root, err := h.fileRoots.Get(in.Root)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		if !root.Writable {
			http.Error(w, "该授权目录为只读，无法创建文件夹", http.StatusForbidden)
			return
		}
		rel, err := CleanRelPath(in.Path)
		if err != nil || rel == "" {
			http.Error(w, "目录路径无效", http.StatusBadRequest)
			return
		}
		if err := ValidateCrossPlatformPath(rel, runtime.GOOS); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		osRoot, err := os.OpenRoot(root.Path)
		if err != nil {
			http.Error(w, "无法打开授权目录", http.StatusInternalServerError)
			return
		}
		defer osRoot.Close()
		if err := mkdirAllInRoot(osRoot, rel); err != nil {
			http.Error(w, "创建目录失败："+err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	case r.Method == http.MethodPost && sub == "trash":
		var in struct {
			Root           string `json:"root"`
			Path           string `json:"path"`
			ExpectedSHA256 string `json:"expected_sha256,omitempty"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		root, err := h.fileRoots.Get(in.Root)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		if err := SafeTrashInRoot(root, in.Path, in.ExpectedSHA256); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	default:
		http.NotFound(w, r)
	}
}

func (h *HostServer) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	root, err := h.fileRoots.Get(r.URL.Query().Get("root"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	rel, err := CleanRelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		http.Error(w, "文件路径无效", http.StatusForbidden)
		return
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		http.Error(w, "无法打开授权目录", http.StatusInternalServerError)
		return
	}
	defer osRoot.Close()
	target := filepath.FromSlash(rel)
	info, err := osRoot.Lstat(target)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		http.Error(w, "文件不存在或禁止下载", http.StatusForbidden)
		return
	}
	f, err := osRoot.Open(target)
	if err != nil {
		http.Error(w, "无法读取文件", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("X-Cage-File-Size", strconv.FormatInt(info.Size(), 10))
	http.ServeContent(w, r, path.Base(rel), info.ModTime(), f)
}

func (h *HostServer) handleFilePart(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	root, err := h.fileRoots.Get(q.Get("root"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	rel, err := CleanRelPath(q.Get("path"))
	if err != nil || rel == "" {
		http.Error(w, "文件路径无效", http.StatusForbidden)
		return
	}
	transferID := q.Get("transfer_id")
	if !transferIDPattern.MatchString(transferID) {
		http.Error(w, "无效的传输标识", http.StatusBadRequest)
		return
	}
	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		http.Error(w, "无法打开授权目录", http.StatusInternalServerError)
		return
	}
	defer osRoot.Close()
	partSys := filepath.FromSlash(partRelPath(rel, transferID))
	if r.Method == http.MethodDelete {
		if !root.Writable {
			http.Error(w, "目标目录为只读授权", http.StatusForbidden)
			return
		}
		if err := osRoot.Remove(partSys); err != nil && !os.IsNotExist(err) {
			http.Error(w, "清理临时文件失败", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		return
	}
	info, serr := osRoot.Lstat(partSys)
	if serr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"exists": false, "size": int64(0)})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"exists": true, "size": info.Size()})
}

func (h *HostServer) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	root, err := h.fileRoots.Get(q.Get("root"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if !root.Writable {
		http.Error(w, "目标目录为只读授权，不允许写入", http.StatusForbidden)
		return
	}
	rel, err := CleanRelPath(q.Get("path"))
	if err != nil || rel == "" {
		http.Error(w, "目标文件路径无效", http.StatusForbidden)
		return
	}
	if err := ValidateCrossPlatformPath(rel, runtime.GOOS); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	transferID := q.Get("transfer_id")
	if !transferIDPattern.MatchString(transferID) {
		http.Error(w, "无效的传输标识", http.StatusBadRequest)
		return
	}
	offset, err := strconv.ParseInt(q.Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		http.Error(w, "无效的断点偏移量", http.StatusBadRequest)
		return
	}
	total, err := strconv.ParseInt(q.Get("total"), 10, 64)
	if err != nil || total < 0 || offset > total {
		http.Error(w, "无效的文件大小声明", http.StatusBadRequest)
		return
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(q.Get("sha256")))
	if expectedSHA != "" && !sha256HexPattern.MatchString(expectedSHA) {
		http.Error(w, "无效的 SHA-256 校验值", http.StatusBadRequest)
		return
	}
	conflict := q.Get("conflict")
	if conflict == "" {
		conflict = "rename"
	}

	// Preflight 95% free-space guard on initial write (FT-07).
	if offset == 0 && total > 0 {
		if free, _ := DiskSpace(root.Path); free > 0 && uint64(total) > free*95/100 {
			http.Error(w, fmt.Sprintf("目标磁盘剩余空间不足（需要 %d 字节，可用 %d 字节）", total, free), http.StatusInsufficientStorage)
			return
		}
	}

	osRoot, err := os.OpenRoot(root.Path)
	if err != nil {
		http.Error(w, "无法打开目标授权目录", http.StatusInternalServerError)
		return
	}
	defer osRoot.Close()

	parentRel := path.Dir(rel)
	if parentRel != "." && parentRel != "" {
		if err := mkdirAllInRoot(osRoot, parentRel); err != nil {
			http.Error(w, "无法创建目标父目录", http.StatusConflict)
			return
		}
	}

	partSys := filepath.FromSlash(partRelPath(rel, transferID))

	flags := os.O_CREATE | os.O_RDWR
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	pf, err := osRoot.OpenFile(partSys, flags, 0o644)
	if err != nil {
		http.Error(w, "无法创建临时传输文件："+err.Error(), http.StatusInternalServerError)
		return
	}
	if offset > 0 {
		info, serr := pf.Stat()
		if serr != nil || info.Size() < offset {
			_ = pf.Close()
			http.Error(w, "断点偏移超出已接收长度，请从头重传", http.StatusConflict)
			return
		}
		if err := pf.Truncate(offset); err != nil {
			_ = pf.Close()
			http.Error(w, "断点截断失败", http.StatusInternalServerError)
			return
		}
		if _, err := pf.Seek(offset, io.SeekStart); err != nil {
			_ = pf.Close()
			http.Error(w, "断点定位失败", http.StatusInternalServerError)
			return
		}
	}

	remaining := total - offset
	buf := make([]byte, transferBufSize)
	written, copyErr := io.CopyBuffer(pf, io.LimitReader(r.Body, remaining+1), buf)
	if copyErr != nil {
		_ = pf.Close()
		http.Error(w, "文件写入中断", http.StatusBadRequest)
		return
	}
	if written > remaining {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		http.Error(w, "上传数据超出声明的文件大小，已丢弃临时文件", http.StatusRequestEntityTooLarge)
		return
	}
	finalSize := offset + written
	if finalSize != total {
		_ = pf.Sync()
		_ = pf.Close()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"committed": false,
			"received":  finalSize,
		})
		return
	}

	// Recompute full-file SHA-256 on disk before atomic commit (FT-04 / FT-05).
	if _, err := pf.Seek(0, io.SeekStart); err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		http.Error(w, "校验定位失败", http.StatusInternalServerError)
		return
	}
	hsum := sha256.New()
	if _, err := io.CopyBuffer(hsum, pf, buf); err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		http.Error(w, "校验读取失败", http.StatusInternalServerError)
		return
	}
	actualSHA := hex.EncodeToString(hsum.Sum(nil))
	if expectedSHA != "" && !EqualSecret(actualSHA, expectedSHA) {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		http.Error(w, "文件完整性校验（SHA-256）不匹配，已丢弃临时文件并保留源文件", http.StatusUnprocessableEntity)
		return
	}
	if err := pf.Sync(); err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		http.Error(w, "磁盘同步失败", http.StatusInternalServerError)
		return
	}
	_ = pf.Close()

	finalRel, skipped, err := resolveConflictInRoot(osRoot, rel, conflict)
	if err != nil {
		_ = osRoot.Remove(partSys)
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if skipped {
		_ = osRoot.Remove(partSys)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"committed": true,
			"skipped":   true,
			"rel_path":  finalRel,
			"sha256":    actualSHA,
		})
		return
	}

	finalSys := filepath.FromSlash(finalRel)
	if err := osRoot.Rename(partSys, finalSys); err != nil {
		_ = osRoot.Remove(partSys)
		http.Error(w, "原子落盘重命名失败："+err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"committed": true,
		"rel_path":  finalRel,
		"sha256":    actualSHA,
		"size":      finalSize,
	})
}

func mkdirAllInRoot(root *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		sys := filepath.FromSlash(cur)
		if info, err := root.Lstat(sys); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return errors.New("路径冲突（非目录或符号链接）")
			}
			continue
		}
		if err := root.Mkdir(sys, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

func resolveConflictInRoot(root *os.Root, rel, policy string) (string, bool, error) {
	sys := filepath.FromSlash(rel)
	if _, err := root.Lstat(sys); os.IsNotExist(err) {
		return rel, false, nil
	}
	switch policy {
	case "overwrite":
		return rel, false, nil
	case "skip":
		return rel, true, nil
	default: // "rename"
		dir := path.Dir(rel)
		base := path.Base(rel)
		ext := path.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		for i := 1; i <= 999; i++ {
			cand := fmt.Sprintf("%s (%d)%s", stem, i, ext)
			if dir != "." && dir != "" {
				cand = dir + "/" + cand
			}
			if _, err := root.Lstat(filepath.FromSlash(cand)); os.IsNotExist(err) {
				return cand, false, nil
			}
		}
		return "", false, errors.New("同名文件数量过多")
	}
}
