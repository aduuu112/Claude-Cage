package workbench

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/remotehost"
	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
)

func TestSupportsClientProjectShareOnDesktopHosts(t *testing.T) {
	// CS-01: macOS, Windows, and Linux hosts must all advertise client_project_share.
	s := &Server{
		profile:    t.TempDir(),
		instanceID: strings.Repeat("a", 64),
		origin:     "http://localhost:17777",
	}
	want := runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"
	if got := s.supportsClientProjectShare(); got != want {
		t.Fatalf("supportsClientProjectShare() = %v, want %v (GOOS=%s)", got, want, runtime.GOOS)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/remote/manifest", nil)
	s.remoteManifest(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("remoteManifest status = %d", rr.Code)
	}
	var entry RemoteEntry
	if err := json.NewDecoder(rr.Body).Decode(&entry); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if entry.Capabilities["client_project_share"] != want {
		t.Fatalf("manifest client_project_share = %v, want %v", entry.Capabilities["client_project_share"], want)
	}
}

func TestWireLinkHostAPIsRejectClientOnlyMode(t *testing.T) {
	s := &Server{
		profile:    t.TempDir(),
		clientOnly: true,
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/wirelink/host", nil)
	s.wireLinkHostStatus(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for clientOnly wireLinkHostStatus, got %d", rr.Code)
	}
}

func TestDeviceRoleAutoInferenceAndSwitching(t *testing.T) {
	// Fresh full install defaults seamlessly to "host" (zero single-machine friction);
	// switching host <-> client persists cleanly.
	freshDir := t.TempDir()
	s := &Server{profile: freshDir}
	if st := s.currentDeviceRole(); st.Role != "host" || !st.CanSwitchToHost {
		t.Fatalf("expected default host role on fresh install, got %+v", st)
	}
	if st, err := s.saveDeviceRole("client"); err != nil || st.Role != "client" {
		t.Fatalf("saveDeviceRole(client) failed: st=%+v err=%v", st, err)
	}
	if st, err := s.saveDeviceRole("host"); err != nil || st.Role != "host" {
		t.Fatalf("saveDeviceRole(host) failed: st=%+v err=%v", st, err)
	}

	// Client-only builds are locked to client.
	co := &Server{profile: t.TempDir(), clientOnly: true}
	if st := co.currentDeviceRole(); st.Role != "client" || !st.LockedClient || st.CanSwitchToHost {
		t.Fatalf("expected locked client role, got %+v", st)
	}
	if _, err := co.saveDeviceRole("host"); err == nil {
		t.Fatalf("expected clientOnly saveDeviceRole(host) to fail")
	}
}

func TestDeleteWireLinkHostAlsoDeletesOrphanedPSK(t *testing.T) {
	dir := t.TempDir()
	g := newRemoteGateway(dir)
	defer g.close()
	s := &Server{profile: dir, remote: g}

	wgKeys, err := wirelink.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := wirelink.GenerateEd25519Seed()
	if err != nil {
		t.Fatal(err)
	}
	tlsID, err := wirelink.NewTLSIdentityFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wirelink.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := g.store.Upsert(remotehost.HostProfile{
		Name:      "Mac-Host",
		Transport: "wirelink",
		Platform:  "darwin",
		WireLink: &remotehost.WireLinkProfile{
			InstanceID:   strings.Repeat("b", 64),
			HostWGPubKey: wgKeys.PublicKey,
			HostSPKIPin:  tlsID.Pin,
			HostWGIP:     wirelink.HostTunnelIP,
			ClientWGIP:   "10.207.0.2",
			Endpoints:    []string{"192.168.1.20:51829"},
		},
	})
	if err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}
	cs := wirelink.NewClientStore(g.store.ProfileDir())
	if err := cs.SavePSK(saved.ID, psk); err != nil {
		t.Fatalf("SavePSK failed: %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/client/hosts/"+saved.ID, nil)
	s.clientRequest(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /api/client/hosts returned %d: %s", rr.Code, rr.Body.String())
	}
	if _, err := cs.LoadPSK(saved.ID); err == nil {
		t.Fatalf("expected PSK to be deleted when WireLink host is removed")
	}
}

func TestRestoreWireLinkHostSkipsClientRole(t *testing.T) {
	dir := t.TempDir()
	s := &Server{profile: dir}
	if _, err := wirelink.NewHostStore(dir).SetEnabled(true, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.saveDeviceRole("client"); err != nil {
		t.Fatal(err)
	}
	s.restoreWireLinkHost()
	if s.wirelinkHost != nil {
		t.Fatalf("expected restoreWireLinkHost to skip starting listener when device role is client")
	}
}

func TestClientShareNameSanitizationAndProjectGroups(t *testing.T) {
	if got := sanitizeClientShareName("  demo-项目 \n"); got != "demo-项目" {
		t.Fatalf("expected sanitized leaf name, got %q", got)
	}
	for _, bad := range []string{"", ".", "..", `C:\work\app`, "/etc/passwd", "a/b", "0123456789abcdef0123456789abcdef"} {
		if got := sanitizeClientShareName(bad); got != "" {
			t.Fatalf("expected sanitizeClientShareName(%q) to be empty, got %q", bad, got)
		}
	}

	dir := t.TempDir()
	mountPath := clientMountRoot + "/0123456789abcdef0123456789abcdef"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		profile: dir,
		clientMounts: map[string]*guestClientMount{
			mountPath: {ctx: ctx, cancel: cancel, name: "demo-项目", device: "Win-Workstation", ready: true},
		},
	}
	groups, err := s.projectGroups()
	if err != nil {
		t.Fatalf("projectGroups failed: %v", err)
	}
	if len(groups) != 1 || groups[0].Workspace != mountPath || groups[0].Name != "demo-项目" || groups[0].Device != "Win-Workstation" {
		t.Fatalf("unexpected project groups for live client share: %+v", groups)
	}
}

func TestClientShareMountIDStability(t *testing.T) {
	profile := t.TempDir()
	s1 := &Server{profile: profile}
	s2 := &Server{profile: profile} // simulates restart with the same client profile

	id1 := s1.clientShareMountID("host-instance-A", "/tmp/work/my-app")
	id2 := s2.clientShareMountID("host-instance-A", "/tmp/work/my-app")
	if !clientMountID.MatchString(id1) {
		t.Fatalf("mount id %q does not match 32-hex format", id1)
	}
	if id1 != id2 {
		t.Fatalf("mount id changed across restarts: %q != %q", id1, id2)
	}
	if otherDir := s1.clientShareMountID("host-instance-A", "/tmp/work/other-app"); otherDir == id1 {
		t.Fatalf("distinct directories collided on mount id %q", id1)
	}
	if otherHost := s1.clientShareMountID("host-instance-B", "/tmp/work/my-app"); otherHost == id1 {
		t.Fatalf("distinct hosts collided on mount id %q", id1)
	}
	otherMachine := &Server{profile: t.TempDir()}
	if otherID := otherMachine.clientShareMountID("host-instance-A", "/tmp/work/my-app"); otherID == id1 {
		t.Fatalf("distinct client machines collided on mount id %q", id1)
	}
}
