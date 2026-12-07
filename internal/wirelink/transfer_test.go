package wirelink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTransferSecurityBoundaries(t *testing.T) {
	// FT-01: Reject path traversal.
	for _, bad := range []string{"../secret", "a/../../etc/passwd", "/etc/passwd", `a\b`, "foo.cage-part"} {
		if _, err := CleanRelPath(bad); err == nil {
			t.Fatalf("expected CleanRelPath(%q) to fail", bad)
		}
	}

	// FT-08: Cross-platform Windows illegal filenames.
	for _, bad := range []string{"a:b.txt", "what?.log", "CON.txt", "trailing ", "dir/aux"} {
		if err := ValidateCrossPlatformPath(bad, "windows"); err == nil {
			t.Fatalf("expected ValidateCrossPlatformPath(%q, windows) to fail", bad)
		}
	}
	if err := ValidateCrossPlatformPath("projects/demo-v1/main.go", "windows"); err != nil {
		t.Fatalf("unexpected error for valid path: %v", err)
	}

	// FT-02: Symlink escape inside authorized root must never be listed or hashed.
	rootDir := t.TempDir()
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	tr := TransferRoot{ID: "r1", Name: "root", Path: rootDir, Writable: true}
	symlinkCreated := true
	if err := os.Symlink(secretFile, filepath.Join(rootDir, "escape.txt")); err != nil {
		if runtime.GOOS == "windows" {
			symlinkCreated = false
		} else {
			t.Fatal(err)
		}
	}
	entries, err := ListEntriesInRoot(tr, "")
	if err != nil {
		t.Fatalf("ListEntriesInRoot failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "ok.txt" {
		t.Fatalf("expected only ok.txt (symlink hidden), got %+v", entries)
	}
	if symlinkCreated {
		if _, _, err := HashFileInRoot(tr, "escape.txt"); err == nil {
			t.Fatalf("expected HashFileInRoot to reject symlink escape")
		}
	}

	// FT-03: Refuse system/forbidden directories as transfer roots.
	store := NewTransferRootStore(t.TempDir())
	if _, err := store.Add("/", "root", true); err == nil {
		t.Fatalf("expected filesystem root to be rejected")
	}
	if _, err := store.Add("/etc", "etc", true); err == nil {
		t.Fatalf("expected /etc to be rejected")
	}

	// UTF-8 safety: rune truncation never splits multi-byte Chinese characters.
	longCN := strings.Repeat("多机协同副机", 30) // 180 runes, 540 bytes
	clipped := truncateRunes(longCN, 120)
	if !utf8.ValidString(clipped) || len([]rune(clipped)) != 120 {
		t.Fatalf("invalid UTF-8 rune truncation: valid=%v runes=%d", utf8.ValidString(clipped), len([]rune(clipped)))
	}

	// TLS certificate auto-rotation preserves SPKI pin identically.
	seed, err := GenerateEd25519Seed()
	if err != nil {
		t.Fatal(err)
	}
	tlsID, err := NewTLSIdentityFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	origPin := tlsID.Pin
	c1, err := tlsID.CurrentCertificate()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate near-expiry (< 2h remaining) and verify transparent re-sign.
	tlsID.mu.Lock()
	tlsID.notAfter = time.Now().Add(30 * time.Minute)
	tlsID.mu.Unlock()
	c2, err := tlsID.CurrentCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if c1.Leaf.SerialNumber.Cmp(c2.Leaf.SerialNumber) == 0 {
		t.Fatalf("expected rotated certificate with fresh serial number")
	}
	if tlsID.Pin != origPin {
		t.Fatalf("SPKI pin changed after rotation")
	}
}

func TestEndToEndWireLinkFileTransferCopyResumeAndIntegrity(t *testing.T) {
	hostProfile := t.TempDir()
	clientProfile := t.TempDir()
	hostDataDir := t.TempDir()
	clientDataDir := t.TempDir()
	instID, _ := RandomHex(32)

	// Configure host with explicit authorized directory.
	hostSrv := NewHostServer(hostProfile, HostCallbacks{
		InstanceID: func() string { return instID },
		HostName:   func() string { return "Mac-Host" },
	})
	hostRoot, err := hostSrv.FileRoots().Add(hostDataDir, "MacStorage", true)
	if err != nil {
		t.Fatal(err)
	}
	// Bind ephemeral WG UDP port so concurrent tests never collide on 51829.
	hostStore := NewHostStore(hostProfile)
	if _, err := hostStore.SetEnabled(true, 0); err != nil {
		t.Fatal(err)
	}
	if err := hostSrv.Start(EphemeralHostTransportFactory); err != nil {
		t.Fatal(err)
	}
	defer hostSrv.Stop()

	st, _ := hostSrv.Status()
	ep := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.ListenPort))
	pairView, err := hostSrv.StartPairing()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	paired, psk, err := RedeemPairing(ctx, clientProfile, pairView.Code, ep, "Win-Client", nil)
	if err != nil {
		t.Fatal(err)
	}
	const hostID = "file-test-host"
	if err := NewClientStore(clientProfile).SavePSK(hostID, psk); err != nil {
		t.Fatal(err)
	}

	// DialHost with dead first endpoint + live second endpoint verifies multi-endpoint failover.
	hostSrv.callbacks.Entry = func() (EntryPayload, error) {
		return EntryPayload{APIProtocol: 1, InstanceID: instID, Platform: "darwin", Runtime: "lima", Origin: "http://localhost:17777", Ticket: strings.Repeat("a", 64)}, nil
	}
	deadEP := "127.0.0.1:1"
	sess, err := DialHost(ctx, clientProfile, hostID, paired.HostWGPub, paired.HostSPKIPin, paired.HostWGIP, paired.ClientWGIP, []string{deadEP, ep}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	httpClient := sess.HTTPClient()
	if httpClient != sess.HTTPClient() {
		t.Fatalf("expected TunnelSession.HTTPClient() to reuse a single shared *http.Client")
	}
	fc := NewFileClient(httpClient)
	clientRootStore := NewTransferRootStore(clientProfile)
	clientRoot, err := clientRootStore.Add(clientDataDir, "WinStorage", true)
	if err != nil {
		t.Fatal(err)
	}

	// Prepare a 512 KiB test file on client.
	payload := bytes.Repeat([]byte("Claude-Cage-WireLink-Transfer-0123456789ABCDEF"), 12000)
	if err := os.WriteFile(filepath.Join(clientDataDir, "dataset.bin"), payload, 0o644); err != nil {
		t.Fatal(err)
	}

	// FT-04: Full RunTransferJob local_to_remote (copy) with SHA-256 verification.
	prog, err := RunTransferJob(ctx, clientRootStore, fc, TransferJobRequest{
		JobID:        "job-1",
		Direction:    "local_to_remote",
		Mode:         "copy",
		SourceRootID: clientRoot.ID,
		SourcePaths:  []string{"dataset.bin"},
		DestRootID:   hostRoot.ID,
		DestDir:      "incoming",
	}, nil)
	if err != nil || prog.State != "completed" || prog.BytesDone != int64(len(payload)) {
		t.Fatalf("local_to_remote failed: prog=%+v err=%v", prog, err)
	}
	gotBytes, err := os.ReadFile(filepath.Join(hostDataDir, "incoming", "dataset.bin"))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("uploaded file content mismatch")
	}

	// FT-05: Corrupted SHA-256 must be rejected with 422 and clean up .cage-part.
	badReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		wireLinkBaseURL+"/v1/files/upload?root="+hostRoot.ID+"&path=corrupt.bin&transfer_id=0123456789abcdef&offset=0&total=5&sha256="+strings.Repeat("0", 64),
		strings.NewReader("hello"))
	badResp, err := httpClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on bad SHA-256, got %d", badResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(hostDataDir, "corrupt.bin")); !os.IsNotExist(err) {
		t.Fatalf("corrupted file must not be committed")
	}

	// Oversized upload body exceeding declared total must be rejected with 413.
	overReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		wireLinkBaseURL+"/v1/files/upload?root="+hostRoot.ID+"&path=oversize.bin&transfer_id=0123456789abcde0&offset=0&total=4",
		strings.NewReader("0123456789"))
	overResp, err := httpClient.Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	overResp.Body.Close()
	if overResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized upload body, got %d", overResp.StatusCode)
	}

	// FT-06: Resumed upload (chunk 1 offset=0, PartOffset probe, chunk 2 auto-resumed via UploadFile offset=-1).
	full := []byte("0123456789")
	sum := sha256.Sum256(full)
	sumHex := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(clientDataDir, "resumed.txt"), full, 0o644); err != nil {
		t.Fatal(err)
	}
	const resumeTID = "abcdef0123456789"
	r1, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		wireLinkBaseURL+"/v1/files/upload?root="+hostRoot.ID+"&path=resumed.txt&transfer_id="+resumeTID+"&offset=0&total=10&sha256="+sumHex,
		bytes.NewReader(full[:5]))
	resp1, err := httpClient.Do(r1)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("chunk 1 failed: resp=%v err=%v", resp1, err)
	}
	resp1.Body.Close()
	partSize, exists, err := fc.PartOffset(ctx, hostRoot.ID, "resumed.txt", resumeTID)
	if err != nil || !exists || partSize != 5 {
		t.Fatalf("expected PartOffset=5 exists=true, got size=%d exists=%v err=%v", partSize, exists, err)
	}
	if _, _, err := fc.UploadFile(ctx, clientRoot, "resumed.txt", hostRoot.ID, "resumed.txt", resumeTID, -1, "overwrite", nil); err != nil {
		t.Fatalf("auto-resumed UploadFile failed: %v", err)
	}
	resumedBytes, err := os.ReadFile(filepath.Join(hostDataDir, "resumed.txt"))
	if err != nil || !bytes.Equal(resumedBytes, full) {
		t.Fatalf("resumed content mismatch: %q", string(resumedBytes))
	}

	// Reverse direction: remote_to_local download + SHA-256 verify!
	progDown, err := RunTransferJob(ctx, clientRootStore, fc, TransferJobRequest{
		JobID:        "job-2",
		Direction:    "remote_to_local",
		Mode:         "copy",
		SourceRootID: hostRoot.ID,
		SourcePaths:  []string{"incoming/dataset.bin"},
		DestRootID:   clientRoot.ID,
		DestDir:      "from-mac",
	}, nil)
	if err != nil || progDown.State != "completed" {
		t.Fatalf("remote_to_local failed: prog=%+v err=%v", progDown, err)
	}
	downBytes, err := os.ReadFile(filepath.Join(clientDataDir, "from-mac", "dataset.bin"))
	if err != nil || !bytes.Equal(downBytes, payload) {
		t.Fatalf("downloaded file mismatch")
	}

	// Security invariant: destructive /v1/files/trash endpoint must NOT exist (404).
	trashReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, wireLinkBaseURL+"/v1/files/trash", strings.NewReader(`{}`))
	trashResp, err := httpClient.Do(trashReq)
	if err != nil {
		t.Fatal(err)
	}
	trashResp.Body.Close()
	if trashResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for removed trash endpoint, got %d", trashResp.StatusCode)
	}

	// Preflight failure (empty directory or unsupported destructive mode) must emit "failed" progress.
	if err := os.MkdirAll(filepath.Join(clientDataDir, "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	var lastProg TransferProgress
	_, modeErr := RunTransferJob(ctx, clientRootStore, fc, TransferJobRequest{
		JobID:        "job-bad-mode",
		Direction:    "local_to_remote",
		Mode:         "archive_move",
		SourceRootID: clientRoot.ID,
		SourcePaths:  []string{"dataset.bin"},
		DestRootID:   hostRoot.ID,
	}, func(p TransferProgress) {
		lastProg = p
	})
	if modeErr == nil || lastProg.State != "failed" {
		t.Fatalf("expected destructive archive_move mode to be rejected, got err=%v prog=%+v", modeErr, lastProg)
	}
	_, emptyErr := RunTransferJob(ctx, clientRootStore, fc, TransferJobRequest{
		JobID:        "job-empty",
		Direction:    "local_to_remote",
		Mode:         "copy",
		SourceRootID: clientRoot.ID,
		SourcePaths:  []string{"empty-dir"},
		DestRootID:   hostRoot.ID,
	}, func(p TransferProgress) {
		lastProg = p
	})
	if emptyErr == nil || lastProg.State != "failed" || lastProg.Error == "" {
		t.Fatalf("expected empty-dir preflight to emit failed progress, got err=%v prog=%+v", emptyErr, lastProg)
	}

	// Bidirectional host-initiated transfer over the same WireGuard + mTLS 1.3 tunnel!
	hostStatus, err := hostSrv.Status()
	if err != nil || len(hostStatus.Peers) != 1 {
		t.Fatalf("expected 1 paired peer on host, got st=%+v err=%v", hostStatus, err)
	}
	peerID := hostStatus.Peers[0].ID
	hostToPeerFC, _, err := hostSrv.PeerFileClient(peerID)
	if err != nil {
		t.Fatalf("HostServer.PeerFileClient failed: %v", err)
	}
	peerRoots, err := hostToPeerFC.ListRoots(ctx)
	foundClientRoot := false
	for _, r := range peerRoots.Roots {
		if r.ID == clientRoot.ID {
			foundClientRoot = true
			break
		}
	}
	if err != nil || !foundClientRoot {
		t.Fatalf("host listing companion roots failed: res=%+v err=%v", peerRoots, err)
	}

	// Host -> Companion push
	hostDoc := []byte("host-initiated-document-payload")
	if err := os.WriteFile(filepath.Join(hostDataDir, "host-doc.txt"), hostDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	pushProg, err := RunTransferJob(ctx, hostSrv.FileRoots(), hostToPeerFC, TransferJobRequest{
		JobID:        "host-push-1",
		PeerID:       peerID,
		Direction:    "local_to_remote",
		Mode:         "copy",
		SourceRootID: hostRoot.ID,
		SourcePaths:  []string{"host-doc.txt"},
		DestRootID:   clientRoot.ID,
		DestDir:      "from-host-push",
	}, nil)
	if err != nil || pushProg.State != "completed" {
		t.Fatalf("host->companion transfer failed: prog=%+v err=%v", pushProg, err)
	}
	pushedBytes, err := os.ReadFile(filepath.Join(clientDataDir, "from-host-push", "host-doc.txt"))
	if err != nil || !bytes.Equal(pushedBytes, hostDoc) {
		t.Fatalf("host->companion file mismatch: %q err=%v", string(pushedBytes), err)
	}

	// Companion -> Host pull initiated from Host
	pullProg, err := RunTransferJob(ctx, hostSrv.FileRoots(), hostToPeerFC, TransferJobRequest{
		JobID:        "host-pull-1",
		PeerID:       peerID,
		Direction:    "remote_to_local",
		Mode:         "copy",
		SourceRootID: clientRoot.ID,
		SourcePaths:  []string{"dataset.bin"},
		DestRootID:   hostRoot.ID,
		DestDir:      "pulled-by-host",
	}, nil)
	if err != nil || pullProg.State != "completed" {
		t.Fatalf("companion->host pull from host failed: prog=%+v err=%v", pullProg, err)
	}
	pulledBytes, err := os.ReadFile(filepath.Join(hostDataDir, "pulled-by-host", "dataset.bin"))
	if err != nil || !bytes.Equal(pulledBytes, payload) {
		t.Fatalf("companion->host pulled file mismatch")
	}

	// Revoking the peer immediately blocks further host->companion file access.
	if err := hostSrv.RevokePeer(peerID); err != nil {
		t.Fatalf("RevokePeer failed: %v", err)
	}
	if _, _, err := hostSrv.PeerFileClient(peerID); err == nil {
		t.Fatalf("expected PeerFileClient to reject revoked peer")
	}
	if _, err := hostToPeerFC.ListRoots(ctx); err == nil {
		t.Fatalf("expected existing peer file client to fail after revocation")
	}
}
