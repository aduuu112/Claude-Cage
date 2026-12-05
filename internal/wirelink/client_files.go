package wirelink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// FileClient talks directly to a remote WireLink host's /v1/files/* over mTLS 1.3.
type FileClient struct {
	http *http.Client
}

// RemoteRootsResponse is returned by GET /v1/files/roots.
type RemoteRootsResponse struct {
	OS       string         `json:"os"`
	HostName string         `json:"host_name"`
	Roots    []TransferRoot `json:"roots"`
}

// RemoteListResponse is returned by GET /v1/files/list.
type RemoteListResponse struct {
	Root       TransferRoot `json:"root"`
	FreeBytes  uint64       `json:"free_bytes"`
	TotalBytes uint64       `json:"total_bytes"`
	Entries    []FileEntry  `json:"entries"`
}

// TransferProgress is emitted continuously during cross-machine file transfer jobs.
type TransferProgress struct {
	JobID       string `json:"job_id"`
	State       string `json:"state"` // "running" | "completed" | "failed" | "canceled"
	Direction   string `json:"direction"`
	Mode        string `json:"mode"` // "copy" | "archive_move"
	CurrentFile string `json:"current_file"`
	FilesDone   int    `json:"files_done"`
	FilesTotal  int    `json:"files_total"`
	BytesDone   int64  `json:"bytes_done"`
	BytesTotal  int64  `json:"bytes_total"`
	SpeedBPS    int64  `json:"speed_bps"`
	FreedBytes  int64  `json:"freed_bytes"`
	Error       string `json:"error,omitempty"`
}

// NewFileClient constructs a FileClient backed by a TunnelSession's HTTPClient.
func NewFileClient(httpClient *http.Client) *FileClient {
	return &FileClient{http: httpClient}
}

const wireLinkBaseURL = "https://cage-wirelink.internal"

func (c *FileClient) ListRoots(ctx context.Context) (RemoteRootsResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/roots", nil)
	if err != nil {
		return RemoteRootsResponse{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return RemoteRootsResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RemoteRootsResponse{}, readRemoteError(resp)
	}
	var out RemoteRootsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&out); err != nil {
		return RemoteRootsResponse{}, err
	}
	return out, nil
}

func (c *FileClient) ListDir(ctx context.Context, rootID, relPath string) (RemoteListResponse, error) {
	q := url.Values{}
	q.Set("root", rootID)
	if relPath != "" {
		q.Set("path", relPath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/list?"+q.Encode(), nil)
	if err != nil {
		return RemoteListResponse{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return RemoteListResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RemoteListResponse{}, readRemoteError(resp)
	}
	var out RemoteListResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return RemoteListResponse{}, err
	}
	return out, nil
}

func (c *FileClient) StatPath(ctx context.Context, rootID, relPath string) (FileStat, error) {
	q := url.Values{}
	q.Set("root", rootID)
	q.Set("path", relPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/stat?"+q.Encode(), nil)
	if err != nil {
		return FileStat{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return FileStat{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FileStat{}, readRemoteError(resp)
	}
	var out FileStat
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&out); err != nil {
		return FileStat{}, err
	}
	return out, nil
}

func (c *FileClient) HashFile(ctx context.Context, rootID, relPath string) (string, int64, error) {
	q := url.Values{}
	q.Set("root", rootID)
	q.Set("path", relPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/hash?"+q.Encode(), nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, readRemoteError(resp)
	}
	var out struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", 0, err
	}
	return out.SHA256, out.Size, nil
}

func (c *FileClient) Mkdir(ctx context.Context, rootID, relPath string) error {
	body, _ := json.Marshal(map[string]string{"root": rootID, "path": relPath})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wireLinkBaseURL+"/v1/files/mkdir", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readRemoteError(resp)
	}
	return nil
}

func (c *FileClient) TrashPath(ctx context.Context, rootID, relPath, expectedSHA string) error {
	body, _ := json.Marshal(map[string]string{
		"root":            rootID,
		"path":            relPath,
		"expected_sha256": expectedSHA,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wireLinkBaseURL+"/v1/files/trash", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readRemoteError(resp)
	}
	return nil
}

func (c *FileClient) RemoveEmptyDir(ctx context.Context, rootID, relPath string) error {
	body, _ := json.Marshal(map[string]string{"root": rootID, "path": relPath})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wireLinkBaseURL+"/v1/files/rmdir-empty", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readRemoteError(resp)
	}
	return nil
}

func (c *FileClient) PartOffset(ctx context.Context, rootID, relPath, transferID string) (int64, bool, error) {
	q := url.Values{}
	q.Set("root", rootID)
	q.Set("path", relPath)
	q.Set("transfer_id", transferID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/part?"+q.Encode(), nil)
	if err != nil {
		return 0, false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false, readRemoteError(resp)
	}
	var out struct {
		Exists bool  `json:"exists"`
		Size   int64 `json:"size"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return 0, false, err
	}
	return out.Size, out.Exists, nil
}

func (c *FileClient) DeletePart(ctx context.Context, rootID, relPath, transferID string) error {
	q := url.Values{}
	q.Set("root", rootID)
	q.Set("path", relPath)
	q.Set("transfer_id", transferID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, wireLinkBaseURL+"/v1/files/part?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readRemoteError(resp)
	}
	return nil
}

func deterministicTransferID(direction, destRootID, destRel string, size int64) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", direction, destRootID, destRel, size)))
	return hex.EncodeToString(h[:12])
}

// UploadFile streams a local file inside localRoot to the remote host with
// full SHA-256 verification and automatic resume support (pass offset < 0 to auto-probe).
func (c *FileClient) UploadFile(
	ctx context.Context,
	localRoot TransferRoot,
	localRel string,
	remoteRootID string,
	remoteRel string,
	transferID string,
	offset int64,
	conflict string,
	onBytes func(delta int64),
) (string, int64, error) {
	// Precompute source SHA-256 so the server atomically validates integrity before commit.
	srcSHA, total, err := HashFileInRoot(localRoot, localRel)
	if err != nil {
		return "", 0, err
	}
	if offset < 0 {
		offset = 0
		if partSize, exists, perr := c.PartOffset(ctx, remoteRootID, remoteRel, transferID); perr == nil && exists && partSize > 0 && partSize < total {
			offset = partSize
			if onBytes != nil {
				onBytes(offset)
			}
		}
	}
	osRoot, err := os.OpenRoot(localRoot.Path)
	if err != nil {
		return "", 0, err
	}
	defer osRoot.Close()
	f, err := osRoot.Open(filepath.FromSlash(localRel))
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", 0, err
		}
	}

	q := url.Values{}
	q.Set("root", remoteRootID)
	q.Set("path", remoteRel)
	q.Set("transfer_id", transferID)
	q.Set("offset", strconv.FormatInt(offset, 10))
	q.Set("total", strconv.FormatInt(total, 10))
	q.Set("sha256", srcSHA)
	if conflict != "" {
		q.Set("conflict", conflict)
	}

	reader := io.Reader(f)
	if onBytes != nil {
		reader = &countingReader{r: f, onBytes: onBytes}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wireLinkBaseURL+"/v1/files/upload?"+q.Encode(), reader)
	if err != nil {
		return "", 0, err
	}
	req.ContentLength = total - offset
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			cleanCtx, cancelClean := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.DeletePart(cleanCtx, remoteRootID, remoteRel, transferID)
			cancelClean()
		}
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, readRemoteError(resp)
	}
	return srcSHA, total, nil
}

// DownloadFile streams a remote file into localRoot with .cage-part atomic commit,
// SHA-256 verification, and Range resume support.
func (c *FileClient) DownloadFile(
	ctx context.Context,
	remoteRootID string,
	remoteRel string,
	localRoot TransferRoot,
	localRel string,
	transferID string,
	conflict string,
	onBytes func(delta int64),
) (string, int64, error) {
	if !localRoot.Writable {
		return "", 0, errors.New("本机目标目录为只读授权，无法写入")
	}
	if err := ValidateCrossPlatformPath(localRel, runtime.GOOS); err != nil {
		return "", 0, err
	}
	expectedSHA, total, err := c.HashFile(ctx, remoteRootID, remoteRel)
	if err != nil {
		return "", 0, err
	}
	if total > 0 {
		if free, _ := DiskSpace(localRoot.Path); free > 0 && uint64(total) > free*95/100 {
			return "", 0, fmt.Errorf("本机磁盘剩余空间不足（需要 %d 字节，可用 %d 字节）", total, free)
		}
	}

	osRoot, err := os.OpenRoot(localRoot.Path)
	if err != nil {
		return "", 0, err
	}
	defer osRoot.Close()
	parentRel := path.Dir(localRel)
	if parentRel != "." && parentRel != "" {
		if err := mkdirAllInRoot(osRoot, parentRel); err != nil {
			return "", 0, err
		}
	}
	partName := "." + path.Base(localRel) + "." + transferID + partSuffix
	partRel := partName
	if parentRel != "." && parentRel != "" {
		partRel = parentRel + "/" + partName
	}
	partSys := filepath.FromSlash(partRel)

	var offset int64
	if info, serr := osRoot.Lstat(partSys); serr == nil && !info.IsDir() && info.Size() > 0 && info.Size() < total {
		offset = info.Size()
		if onBytes != nil {
			onBytes(offset)
		}
	}

	q := url.Values{}
	q.Set("root", remoteRootID)
	q.Set("path", remoteRel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wireLinkBaseURL+"/v1/files/download?"+q.Encode(), nil)
	if err != nil {
		return "", 0, err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return "", 0, readRemoteError(resp)
	}
	if resp.StatusCode == http.StatusOK {
		offset = 0
	}

	flags := os.O_CREATE | os.O_RDWR
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	pf, err := osRoot.OpenFile(partSys, flags, 0o644)
	if err != nil {
		return "", 0, err
	}
	if offset > 0 {
		if _, err := pf.Seek(offset, io.SeekStart); err != nil {
			_ = pf.Close()
			return "", 0, err
		}
	}
	srcReader := io.Reader(resp.Body)
	if onBytes != nil {
		srcReader = &countingReader{r: resp.Body, onBytes: onBytes}
	}
	buf := make([]byte, transferBufSize)
	if _, err := io.CopyBuffer(pf, srcReader, buf); err != nil {
		_ = pf.Close()
		if ctx.Err() != nil {
			_ = osRoot.Remove(partSys)
		}
		return "", 0, err
	}

	// Verify full-file SHA-256 before atomic commit.
	if _, err := pf.Seek(0, io.SeekStart); err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		return "", 0, err
	}
	hsum := sha256.New()
	n, err := io.CopyBuffer(hsum, pf, buf)
	if err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		return "", 0, err
	}
	gotSHA := hex.EncodeToString(hsum.Sum(nil))
	if !EqualSecret(gotSHA, expectedSHA) {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		return "", 0, errors.New("下载文件 SHA-256 校验失败，已清理临时文件并保留源文件")
	}
	if err := pf.Sync(); err != nil {
		_ = pf.Close()
		_ = osRoot.Remove(partSys)
		return "", 0, err
	}
	_ = pf.Close()

	finalRel, skipped, err := resolveConflictInRoot(osRoot, localRel, conflict)
	if err != nil {
		_ = osRoot.Remove(partSys)
		return "", 0, err
	}
	if skipped {
		_ = osRoot.Remove(partSys)
		return gotSHA, n, nil
	}
	if err := osRoot.Rename(partSys, filepath.FromSlash(finalRel)); err != nil {
		_ = osRoot.Remove(partSys)
		return "", 0, err
	}
	return gotSHA, n, nil
}

// TransferJobRequest describes a high-level copy or archive_move job.
type TransferJobRequest struct {
	JobID          string   `json:"job_id"`
	Direction      string   `json:"direction"` // "local_to_remote" | "remote_to_local"
	Mode           string   `json:"mode"`      // "copy" | "archive_move"
	SourceRootID   string   `json:"source_root"`
	SourcePaths    []string `json:"source_paths"`
	DestRootID     string   `json:"dest_root"`
	DestDir        string   `json:"dest_dir"`
	ConflictPolicy string   `json:"conflict_policy"`
}

type plannedFile struct {
	srcRel  string
	destRel string
	size    int64
}

// RunTransferJob executes a validated copy or archive_move job across WireLink,
// emitting progress updates via onProgress.
func RunTransferJob(
	ctx context.Context,
	localStore *TransferRootStore,
	remote *FileClient,
	req TransferJobRequest,
	onProgress func(TransferProgress),
) (TransferProgress, error) {
	prog := TransferProgress{
		JobID:     req.JobID,
		State:     "running",
		Direction: req.Direction,
		Mode:      req.Mode,
	}
	emit := func() {
		if onProgress != nil {
			onProgress(prog)
		}
	}
	fail := func(err error) (TransferProgress, error) {
		if ctx.Err() != nil {
			prog.State = "canceled"
		} else {
			prog.State = "failed"
			prog.Error = err.Error()
		}
		emit()
		return prog, err
	}
	if req.Mode != "copy" && req.Mode != "archive_move" {
		return fail(errors.New("传输模式必须是 copy 或 archive_move"))
	}
	if len(req.SourcePaths) == 0 {
		return fail(errors.New("请至少选择一个文件或文件夹"))
	}
	destDir, err := CleanRelPath(req.DestDir)
	if err != nil {
		return fail(err)
	}
	conflict := req.ConflictPolicy
	if conflict == "" {
		conflict = "rename"
	}

	remoteMeta, err := remote.ListRoots(ctx)
	if err != nil {
		return fail(err)
	}

	var plan []plannedFile
	var srcDirs []string
	var localRoot TransferRoot
	var destFreeBytes uint64
	var targetOS string

	switch req.Direction {
	case "local_to_remote":
		localRoot, err = localStore.Get(req.SourceRootID)
		if err != nil {
			return fail(err)
		}
		var remoteDest *TransferRoot
		for i := range remoteMeta.Roots {
			if remoteMeta.Roots[i].ID == req.DestRootID {
				remoteDest = &remoteMeta.Roots[i]
				break
			}
		}
		if remoteDest == nil {
			return fail(errors.New("未找到对端目标目录"))
		}
		if !remoteDest.Writable {
			return fail(errors.New("对端目标目录为只读，无法写入"))
		}
		destFreeBytes = remoteDest.FreeBytes
		targetOS = remoteMeta.OS

		osRoot, err := os.OpenRoot(localRoot.Path)
		if err != nil {
			return fail(err)
		}
		for _, rawSrc := range req.SourcePaths {
			rel, cerr := CleanRelPath(rawSrc)
			if cerr != nil || rel == "" {
				osRoot.Close()
				return fail(errors.New("源路径无效"))
			}
			base := path.Base(rel)
			info, serr := osRoot.Lstat(filepath.FromSlash(rel))
			if serr != nil || info.Mode()&os.ModeSymlink != 0 {
				osRoot.Close()
				return fail(errors.New("源文件不存在或禁止传输符号链接"))
			}
			if !info.IsDir() {
				dRel := joinRel(destDir, base)
				plan = append(plan, plannedFile{srcRel: rel, destRel: dRel, size: info.Size()})
				continue
			}
			srcDirs = append(srcDirs, rel)
			err = fs.WalkDir(osRoot.FS(), rel, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 || strings.HasSuffix(d.Name(), partSuffix) || d.Name() == ".DS_Store" {
					if d != nil && d.IsDir() && d.Type()&os.ModeSymlink != 0 {
						return fs.SkipDir
					}
					return nil
				}
				fi, ferr := d.Info()
				if ferr != nil {
					return nil
				}
				sub := strings.TrimPrefix(p, rel)
				sub = strings.TrimPrefix(sub, "/")
				dRel := joinRel(joinRel(destDir, base), sub)
				plan = append(plan, plannedFile{srcRel: p, destRel: dRel, size: fi.Size()})
				return nil
			})
			if err != nil {
				osRoot.Close()
				return fail(err)
			}
		}
		osRoot.Close()

	case "remote_to_local":
		localRoot, err = localStore.Get(req.DestRootID)
		if err != nil {
			return fail(err)
		}
		if !localRoot.Writable {
			return fail(errors.New("本机目标目录为只读，无法写入"))
		}
		destFreeBytes = localRoot.FreeBytes
		targetOS = runtime.GOOS

		for _, rawSrc := range req.SourcePaths {
			rel, cerr := CleanRelPath(rawSrc)
			if cerr != nil || rel == "" {
				return fail(errors.New("对端源路径无效"))
			}
			isDir, cerr := collectRemoteFiles(ctx, remote, req.SourceRootID, rel, joinRel(destDir, path.Base(rel)), &plan)
			if cerr != nil {
				return fail(cerr)
			}
			if isDir {
				srcDirs = append(srcDirs, rel)
			}
		}

	default:
		return fail(errors.New("无效的传输方向"))
	}

	if len(plan) == 0 {
		return fail(errors.New("所选目录为空，没有可传输的文件"))
	}
	var totalBytes int64
	for _, f := range plan {
		if err := ValidateCrossPlatformPath(f.destRel, targetOS); err != nil {
			return fail(err)
		}
		totalBytes += f.size
	}
	if destFreeBytes > 0 && uint64(totalBytes) > destFreeBytes*95/100 {
		return fail(fmt.Errorf("目标磁盘剩余空间不足（本次需要 %.2f GB，可用 %.2f GB）", float64(totalBytes)/(1<<30), float64(destFreeBytes)/(1<<30)))
	}

	prog.FilesTotal = len(plan)
	prog.BytesTotal = totalBytes
	emit()

	start := time.Now()
	lastEmit := time.Now()
	addBytes := func(delta int64) {
		prog.BytesDone += delta
		now := time.Now()
		if now.Sub(lastEmit) >= 120*time.Millisecond {
			elapsed := now.Sub(start).Seconds()
			if elapsed > 0 {
				prog.SpeedBPS = int64(float64(prog.BytesDone) / elapsed)
			}
			lastEmit = now
			emit()
		}
	}

	// Execute all file transfers with SHA-256 verification before touching any source file.
	verifiedSHAs := make(map[string]string, len(plan))
	for _, item := range plan {
		if ctx.Err() != nil {
			prog.State = "canceled"
			emit()
			return prog, ctx.Err()
		}
		prog.CurrentFile = item.srcRel
		emit()
		tid := deterministicTransferID(req.Direction, req.DestRootID, item.destRel, item.size)
		var sha string
		if req.Direction == "local_to_remote" {
			sha, _, err = remote.UploadFile(ctx, localRoot, item.srcRel, req.DestRootID, item.destRel, tid, -1, conflict, addBytes)
		} else {
			sha, _, err = remote.DownloadFile(ctx, req.SourceRootID, item.srcRel, localRoot, item.destRel, tid, conflict, addBytes)
		}
		if err != nil {
			if ctx.Err() != nil {
				prog.State = "canceled"
			} else {
				prog.State = "failed"
				prog.Error = err.Error()
			}
			emit()
			return prog, err
		}
		verifiedSHAs[item.srcRel] = sha
		prog.FilesDone++
		emit()
	}

	// Only after 100% of files pass SHA-256 commit do we safely move each verified
	// source file individually to Trash (verifying its SHA-256 again so newly added
	// or modified files during a long transfer are NEVER lost), then prune only
	// directories that have become completely empty.
	if req.Mode == "archive_move" {
		for _, item := range plan {
			expectedSHA := verifiedSHAs[item.srcRel]
			if req.Direction == "local_to_remote" {
				if err := SafeTrashInRoot(localRoot, item.srcRel, expectedSHA); err != nil {
					prog.State = "failed"
					prog.Error = "文件已安全复制到目标端，但源文件移入废纸篓失败：" + err.Error()
					emit()
					return prog, err
				}
			} else {
				if err := remote.TrashPath(ctx, req.SourceRootID, item.srcRel, expectedSHA); err != nil {
					prog.State = "failed"
					prog.Error = "文件已安全复制到本机，但对端源文件移入废纸篓失败：" + err.Error()
					emit()
					return prog, err
				}
			}
		}
		for _, dir := range srcDirs {
			if req.Direction == "local_to_remote" {
				_ = RemoveEmptyDirInRoot(localRoot, dir)
			} else {
				_ = remote.RemoveEmptyDir(ctx, req.SourceRootID, dir)
			}
		}
		prog.FreedBytes = totalBytes
	}

	prog.State = "completed"
	prog.CurrentFile = ""
	elapsed := time.Since(start).Seconds()
	if elapsed > 0 {
		prog.SpeedBPS = int64(float64(prog.BytesDone) / elapsed)
	}
	emit()
	return prog, nil
}

func collectRemoteFiles(ctx context.Context, remote *FileClient, rootID, srcRel, destRel string, out *[]plannedFile) (bool, error) {
	st, err := remote.StatPath(ctx, rootID, srcRel)
	if err != nil {
		return false, err
	}
	if !st.IsDir {
		*out = append(*out, plannedFile{srcRel: srcRel, destRel: destRel, size: st.TotalBytes})
		return false, nil
	}
	list, err := remote.ListDir(ctx, rootID, srcRel)
	if err != nil {
		return true, err
	}
	for _, e := range list.Entries {
		childDest := joinRel(destRel, e.Name)
		if !e.IsDir {
			*out = append(*out, plannedFile{srcRel: e.RelPath, destRel: childDest, size: e.Size})
		} else {
			if _, err := collectRemoteFiles(ctx, remote, rootID, e.RelPath, childDest, out); err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

func joinRel(a, b string) string {
	a = strings.Trim(a, "/")
	b = strings.Trim(b, "/")
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "/" + b
}

type countingReader struct {
	r       io.Reader
	onBytes func(int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.onBytes != nil {
		c.onBytes(int64(n))
	}
	return n, err
}

func readRemoteError(resp *http.Response) error {
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	text := strings.TrimSpace(string(msg))
	if text == "" {
		text = fmt.Sprintf("对端文件服务返回 HTTP %d", resp.StatusCode)
	}
	return errors.New(text)
}
