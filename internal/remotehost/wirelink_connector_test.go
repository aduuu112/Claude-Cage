package remotehost

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
)

func TestValidateManifestAcceptsDesktopLimaHosts(t *testing.T) {
	// RH-02: ValidateManifest must accept darwin/lima, windows/lima, and linux/lima hosts
	// so any full Cage installation can symmetrically act as Host or Companion.
	for _, platform := range []string{"darwin", "windows", "linux"} {
		m := ServerManifest{
			APIProtocol:  APIProtocol,
			InstanceID:   strings.Repeat("a", 64),
			Version:      "0.2.5",
			Platform:     platform,
			Runtime:      "lima",
			Origin:       "http://localhost:17777",
			Ticket:       strings.Repeat("b", 64),
			Capabilities: map[string]bool{"client_project_share": true},
		}
		if err := ValidateManifest(m); err != nil {
			t.Fatalf("expected %s/lima manifest to be valid, got: %v", platform, err)
		}
	}
}

func TestStoreLegacySSHCompatibilityAndWireLinkConnect(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	// RH-01: Legacy SSH profile without Transport defaults to "ssh".
	sshProf, err := store.Upsert(HostProfile{
		Name:     "Legacy-Linux",
		Host:     "192.168.1.10",
		Port:     22,
		User:     "ubuntu",
		Platform: "linux",
		Auth:     AuthConfig{Kind: "agent"},
	})
	if err != nil {
		t.Fatalf("legacy SSH upsert failed: %v", err)
	}
	if sshProf.Transport != "ssh" {
		t.Fatalf("expected default transport 'ssh', got %q", sshProf.Transport)
	}

	// Spin up mock localhost cage serve backend + real WireLink HostServer.
	instID := strings.Repeat("c", 64)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/session":
			http.SetCookie(w, &http.Cookie{Name: "cage_session_test", Value: "ok", Path: "/", HttpOnly: true})
			w.WriteHeader(http.StatusOK)
		case "/api/status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ready": true, "mode": "darwin-mother"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	backendPort, _ := strconv.Atoi(bu.Port())

	hostDir := t.TempDir()
	hostSrv := wirelink.NewHostServer(hostDir, wirelink.HostCallbacks{
		InstanceID:   func() string { return instID },
		HostName:     func() string { return "Mac-Mother" },
		LoopbackPort: func() (int, error) { return backendPort, nil },
		Entry: func() (wirelink.EntryPayload, error) {
			return wirelink.EntryPayload{
				APIProtocol:  APIProtocol,
				InstanceID:   instID,
				Version:      "0.2.5",
				Platform:     "darwin",
				Runtime:      "lima",
				Origin:       "http://localhost:" + strconv.Itoa(backendPort),
				Ticket:       strings.Repeat("t", 64),
				Capabilities: map[string]bool{"client_project_share": true},
			}, nil
		},
	})
	if _, err := hostSrv.SetEnabled(true, 0, wirelink.EphemeralHostTransportFactory); err != nil {
		t.Fatalf("HostServer.SetEnabled failed: %v", err)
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
	paired, psk, err := wirelink.RedeemPairing(ctx, dir, pairView.Code, ep, "Win-Thin-Client", nil)
	if err != nil {
		t.Fatalf("RedeemPairing failed: %v", err)
	}

	saved, err := store.Upsert(HostProfile{
		Name:      paired.HostName,
		Transport: "wirelink",
		Platform:  "darwin",
		WireLink: &WireLinkProfile{
			InstanceID:   paired.InstanceID,
			HostWGPubKey: paired.HostWGPub,
			HostSPKIPin:  paired.HostSPKIPin,
			HostWGIP:     paired.HostWGIP,
			ClientWGIP:   paired.ClientWGIP,
			Endpoints:    []string{ep},
		},
	})
	if err != nil {
		t.Fatalf("wirelink HostProfile upsert failed: %v", err)
	}
	if err := wirelink.NewClientStore(dir).SavePSK(saved.ID, psk); err != nil {
		t.Fatal(err)
	}

	// Connect via connectWireLink and call /api/status through the standard *Session!
	sess, err := connectWireLink(ctx, dir, saved, func(string) {})
	if err != nil {
		t.Fatalf("connectWireLink failed: %v", err)
	}
	defer sess.Close()
	if sess.Manifest.Platform != "darwin" || sess.Manifest.Runtime != "lima" || !sess.Manifest.Capabilities["client_project_share"] {
		t.Fatalf("unexpected manifest: %+v", sess.Manifest)
	}
	resp, err := sess.Client.Get(sess.Origin + "/api/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/status via wirelink Session failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// RH-03: Mismatched InstanceID must be rejected.
	badSaved := saved
	badWL := *saved.WireLink
	badWL.InstanceID = strings.Repeat("f", 64)
	badSaved.WireLink = &badWL
	if _, err := connectWireLink(ctx, dir, badSaved, func(string) {}); err == nil {
		t.Fatalf("expected instance_mismatch error")
	}
}
