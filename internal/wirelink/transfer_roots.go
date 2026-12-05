package wirelink

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	transferRootsFile = "transfer-roots.json"
	maxTransferRoots  = 32
)

// TransferRoot represents one explicitly user-authorized directory for
// cross-machine file transfer. Only paths inside these roots may be accessed.
type TransferRoot struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Writable   bool   `json:"writable"`
	AddedAt    string `json:"added_at"`
	FreeBytes  uint64 `json:"free_bytes,omitempty"`
	TotalBytes uint64 `json:"total_bytes,omitempty"`
}

type transferRootsPayload struct {
	Version int            `json:"version"`
	Roots   []TransferRoot `json:"roots"`
}

// TransferRootStore manages <profile>/transfer-roots.json safely.
type TransferRootStore struct {
	profileDir string
	mu         *sync.Mutex
}

func NewTransferRootStore(profileDir string) *TransferRootStore {
	return &TransferRootStore{
		profileDir: profileDir,
		mu:         lockFor(profileDir + ":transfer-roots"),
	}
}

// DefaultStorageDir returns the safe zero-config default storage folder (~/CageStorage).
func DefaultStorageDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("无法定位用户主目录")
	}
	return filepath.Join(home, "CageStorage"), nil
}

// List returns all explicitly authorized transfer roots (seeding ~/CageStorage
// automatically on first access so new users have an immediate safe storage station),
// enriched with live disk free/total space.
func (s *TransferRootStore) List() ([]TransferRoot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots, err := s.loadOrSeedLocked()
	if err != nil {
		return nil, err
	}
	out := make([]TransferRoot, 0, len(roots))
	for _, r := range roots {
		r.FreeBytes, r.TotalBytes = DiskSpace(r.Path)
		out = append(out, r)
	}
	return out, nil
}

// Get retrieves one authorized root by ID.
func (s *TransferRootStore) Get(id string) (TransferRoot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots, err := s.loadOrSeedLocked()
	if err != nil {
		return TransferRoot{}, err
	}
	for _, r := range roots {
		if r.ID == id {
			r.FreeBytes, r.TotalBytes = DiskSpace(r.Path)
			return r, nil
		}
	}
	return TransferRoot{}, errors.New("未找到该已授权的传输目录")
}

// Add explicitly authorizes a user-selected directory after validating it is
// not a forbidden system, SSH, or Cage configuration directory.
func (s *TransferRootStore) Add(rawPath, name string, writable bool) (TransferRoot, error) {
	clean, err := s.validateRootPath(rawPath)
	if err != nil {
		return TransferRoot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	roots, err := s.loadOrSeedLocked()
	if err != nil {
		return TransferRoot{}, err
	}
	for i, existing := range roots {
		if sameCleanPath(existing.Path, clean) {
			if strings.TrimSpace(name) != "" {
				roots[i].Name = strings.TrimSpace(name)
			}
			roots[i].Writable = writable
			if err := writePrivateJSON(s.profileDir, transferRootsFile, transferRootsPayload{Version: storeFormatVersion, Roots: roots}); err != nil {
				return TransferRoot{}, err
			}
			res := roots[i]
			res.FreeBytes, res.TotalBytes = DiskSpace(res.Path)
			return res, nil
		}
	}
	if len(roots) >= maxTransferRoots {
		return TransferRoot{}, errors.New("已授权传输目录数量已达上限（32 个）")
	}
	label := strings.TrimSpace(name)
	if label == "" {
		label = filepath.Base(clean)
	}
	rec := TransferRoot{
		ID:       uuid.NewString(),
		Name:     label,
		Path:     clean,
		Writable: writable,
		AddedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	roots = append(roots, rec)
	if err := writePrivateJSON(s.profileDir, transferRootsFile, transferRootsPayload{Version: storeFormatVersion, Roots: roots}); err != nil {
		return TransferRoot{}, err
	}
	rec.FreeBytes, rec.TotalBytes = DiskSpace(rec.Path)
	return rec, nil
}

// Remove revokes authorization for a transfer root (never deletes user files).
func (s *TransferRootStore) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots, err := s.loadOrSeedLocked()
	if err != nil {
		return err
	}
	for i, r := range roots {
		if r.ID == id {
			roots = append(roots[:i], roots[i+1:]...)
			return writePrivateJSON(s.profileDir, transferRootsFile, transferRootsPayload{Version: storeFormatVersion, Roots: roots})
		}
	}
	return errors.New("未找到该传输目录")
}

func (s *TransferRootStore) loadOrSeedLocked() ([]TransferRoot, error) {
	var data transferRootsPayload
	ok, err := readPrivateJSON(s.profileDir, transferRootsFile, &data)
	if err != nil {
		return nil, err
	}
	if ok {
		if data.Version != storeFormatVersion {
			return nil, errors.New("unsupported transfer-roots.json version")
		}
		if data.Roots == nil {
			data.Roots = []TransferRoot{}
		}
		return data.Roots, nil
	}
	// Seed a safe default ~/CageStorage directory on first use.
	var seeded []TransferRoot
	if defDir, derr := DefaultStorageDir(); derr == nil {
		if mkErr := os.MkdirAll(defDir, 0o755); mkErr == nil {
			seeded = append(seeded, TransferRoot{
				ID:       uuid.NewString(),
				Name:     "CageStorage",
				Path:     defDir,
				Writable: true,
				AddedAt:  time.Now().UTC().Format(time.RFC3339),
			})
		}
	}
	if err := writePrivateJSON(s.profileDir, transferRootsFile, transferRootsPayload{Version: storeFormatVersion, Roots: seeded}); err != nil {
		return nil, err
	}
	return seeded, nil
}

func (s *TransferRootStore) validateRootPath(rawPath string) (string, error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" || !filepath.IsAbs(rawPath) {
		return "", errors.New("请选择本机绝对路径文件夹")
	}
	if runtime.GOOS == "windows" && strings.HasPrefix(rawPath, `\\`) {
		return "", errors.New("请选择本机磁盘目录，不支持网络 UNC 路径")
	}
	clean := filepath.Clean(rawPath)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = filepath.Clean(resolved)
	}
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return "", errors.New("所选文件夹不存在或无法访问")
	}

	// Refuse filesystem root (e.g. "/" or "C:\").
	if filepath.Dir(clean) == clean {
		return "", errors.New("不能授权整个磁盘根目录，请选择具体文件夹")
	}

	forbidden := forbiddenTransferPaths(s.profileDir)
	for _, f := range forbidden {
		if pathsOverlap(clean, f) {
			return "", errors.New("系统目录、SSH 密钥目录与 Cage 配置目录禁止作为传输目录")
		}
	}
	return clean, nil
}

func forbiddenTransferPaths(profileDir string) []string {
	var list []string
	if profileDir != "" {
		list = append(list, filepath.Clean(profileDir))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		list = append(list,
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".claude-cage"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".aws"),
		)
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)"} {
			if v := os.Getenv(env); v != "" {
				list = append(list, v)
			}
		}
	} else {
		list = append(list, "/proc", "/sys", "/dev", "/etc", "/boot", "/run", "/bin", "/sbin", "/usr", "/System", "/Library", "/Applications")
	}
	// Note: filter out home itself if filepath.Dir(profileDir) happened to be home!
	home, _ := os.UserHomeDir()
	out := make([]string, 0, len(list))
	for _, p := range list {
		c := filepath.Clean(p)
		if home != "" && sameCleanPath(c, filepath.Clean(home)) {
			continue
		}
		if filepath.Dir(c) == c {
			continue
		}
		out = append(out, c)
		if r, err := filepath.EvalSymlinks(c); err == nil && !sameCleanPath(r, c) {
			out = append(out, filepath.Clean(r))
		}
	}
	return out
}

func sameCleanPath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func pathsOverlap(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if sameCleanPath(a, b) {
		return true
	}
	sep := string(filepath.Separator)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		la, lb := strings.ToLower(a), strings.ToLower(b)
		return strings.HasPrefix(la, lb+sep) || strings.HasPrefix(lb, la+sep)
	}
	return strings.HasPrefix(a, b+sep) || strings.HasPrefix(b, a+sep)
}
