package wirelink

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func TestPairingEncodeDecodeAndConfirmCode(t *testing.T) {
	wg, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ephem, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := GenerateEd25519Seed()
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewTLSIdentityFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := GeneratePairSecret()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := RandomHex(32)
	if err != nil {
		t.Fatal(err)
	}

	payload := PairingPayload{
		Version:          1,
		HostName:         "Test-MacBook",
		InstanceID:       inst,
		PairWGPubKey:     wg.PublicKey,
		PairClientWGPriv: ephem.PrivateKey,
		HostSPKIPin:      id.Pin,
		PairSecret:       secret,
		PSK:              psk,
		Endpoints:        []string{"127.0.0.1:51829"},
		ClientWGIP:       "10.207.0.2",
		ExpiresAt:        time.Now().Add(5 * time.Minute).Unix(),
	}
	view, err := EncodePairing(payload)
	if err != nil {
		t.Fatalf("EncodePairing failed: %v", err)
	}
	if !strings.HasPrefix(view.Code, PairingCodePrefix) {
		t.Fatalf("unexpected code prefix: %s", view.Code)
	}
	if len(view.ConfirmCode) != 6 {
		t.Fatalf("expected 6-digit confirm code, got %q", view.ConfirmCode)
	}

	// WL-01: Decode round-trip with whitespace noise.
	decoded, err := DecodePairing("  "+view.Code+"\n ", time.Now())
	if err != nil {
		t.Fatalf("DecodePairing failed: %v", err)
	}
	if decoded.InstanceID != inst || decoded.PairSecret != secret || DeriveConfirmCode(decoded.PairSecret) != view.ConfirmCode {
		t.Fatalf("decoded payload mismatch")
	}

	// WL-02: Expired pairing code must be rejected.
	if _, err := DecodePairing(view.Code, time.Now().Add(6*time.Minute)); err == nil {
		t.Fatalf("expected expired pairing code to fail")
	}
}

func TestDiscoveryBeaconContainsNoSecrets(t *testing.T) {
	// WL-07: Discovery announcement must never serialize keys/tokens/paths.
	ann := DiscoveryAnnouncement{
		Op:             "announce",
		Version:        1,
		Nonce:          "0123456789abcdef",
		Name:           "MacBook-Pro",
		InstancePrefix: "abcdef012345",
		SPKIPrefix:     "sha256:AAAA",
		WGPort:         51829,
		PairingOpen:    true,
		Timestamp:      time.Now().Unix(),
	}
	raw, err := json.Marshal(ann)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{"private", "psk", "secret", "ticket", "token", "proxy", "claude"} {
		if strings.Contains(strings.ToLower(text), forbidden) {
			t.Fatalf("discovery beacon leaked forbidden field %q: %s", forbidden, text)
		}
	}
}

func TestEndToEndUserspaceWireGuardPairingEntryConnectUpgradeAndRevoke(t *testing.T) {
	// Start a mock localhost cage serve backend supporting REST + HTTP 101 Upgrade: cage-sftp-v1.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ping" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"pong":true}`))
			return
		}
		if r.URL.Path == "/api/projects/client-share" && strings.EqualFold(r.Header.Get("Upgrade"), "cage-sftp-v1") {
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				http.Error(w, "hijack failed", 500)
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: cage-sftp-v1\r\n\r\n")
			_ = buf.Flush()
			// Echo back one line over the upgraded raw stream to prove bidirectional 101 Upgrade works!
			line, _ := buf.ReadString('\n')
			_, _ = io.WriteString(conn, "ECHO:"+line)
			return
		}
		http.NotFound(w, r)
	}))
	defer backend.Close()

	bu, _ := url.Parse(backend.URL)
	backendPort, _ := strconv.Atoi(bu.Port())
	instID, _ := RandomHex(32)

	hostDir := t.TempDir()
	clientDir := t.TempDir()

	hostStore := NewHostStore(hostDir)
	if _, err := hostStore.SetEnabled(true, 0); err != nil {
		t.Fatal(err)
	}

	hostSrv := NewHostServer(hostDir, HostCallbacks{
		InstanceID: func() string { return instID },
		HostName:   func() string { return "Test-Mac-Host" },
		LoopbackPort: func() (int, error) {
			return backendPort, nil
		},
		Entry: func() (EntryPayload, error) {
			return EntryPayload{
				APIProtocol: 1,
				InstanceID:  instID,
				Version:     "0.2.5",
				Platform:    "darwin",
				Runtime:     "lima",
				Origin:      "http://localhost:" + strconv.Itoa(backendPort),
				Ticket:      strings.Repeat("a", 64),
				Capabilities: map[string]bool{
					"client_project_share": true,
					"terminal":             true,
				},
			}, nil
		},
	})
	if err := hostSrv.Start(EphemeralHostTransportFactory); err != nil {
		t.Fatalf("HostServer.Start failed: %v", err)
	}
	defer hostSrv.Stop()

	st, err := hostSrv.Status()
	if err != nil || !st.Running || st.ListenPort <= 0 {
		t.Fatalf("unexpected host status: %+v err=%v", st, err)
	}
	localEP := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.ListenPort))

	// Open pairing window.
	pairView, err := hostSrv.StartPairing()
	if err != nil {
		t.Fatalf("StartPairing failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Redeem pairing over real userspace WireGuard + mTLS 1.3!
	paired, psk, err := RedeemPairing(ctx, clientDir, pairView.Code, localEP, "Test-Windows-Client", nil)
	if err != nil {
		t.Fatalf("RedeemPairing failed: %v", err)
	}
	if paired.InstanceID != instID || paired.HostWGIP != HostTunnelIP {
		t.Fatalf("unexpected pairing response: %+v", paired)
	}

	// WL-03: Replay of the same pairing code must fail.
	replayCtx, replayCancel := context.WithTimeout(ctx, 3*time.Second)
	if _, _, err := RedeemPairing(replayCtx, clientDir, pairView.Code, localEP, "Replay-Client", nil); err == nil {
		replayCancel()
		t.Fatalf("expected pairing code replay to fail")
	}
	replayCancel()

	// Save client PSK and dial as a permanent paired peer.
	const hostID = "test-host-id"
	cStore := NewClientStore(clientDir)
	if err := cStore.SavePSK(hostID, psk); err != nil {
		t.Fatal(err)
	}

	// WL-04: Tampered SPKI pin must be rejected by mTLS VerifyConnection.
	badPin := "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	badCtx, badCancel := context.WithTimeout(ctx, 5*time.Second)
	if _, err := DialHost(badCtx, clientDir, hostID, paired.HostWGPub, badPin, paired.HostWGIP, paired.ClientWGIP, []string{localEP}, nil); err == nil {
		badCancel()
		t.Fatalf("expected DialHost with tampered SPKI pin to fail")
	}
	badCancel()

	// Valid DialHost over real userspace WireGuard + mTLS 1.3.
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	sess, err := DialHost(dialCtx, clientDir, hostID, paired.HostWGPub, paired.HostSPKIPin, paired.HostWGIP, paired.ClientWGIP, []string{localEP}, nil)
	if err != nil {
		t.Fatalf("DialHost failed: %v", err)
	}
	defer sess.Close()
	if sess.Entry.InstanceID != instID || !sess.Entry.Capabilities["client_project_share"] {
		t.Fatalf("unexpected entry: %+v", sess.Entry)
	}

	// WL-06: CONNECT to any port other than backendPort must be refused.
	wrongPort := backendPort + 1
	if wrongPort > 65535 {
		wrongPort = backendPort - 1
	}
	if badConn, err := sess.DialLoopbackContext(ctx, wrongPort); err == nil {
		_ = badConn.Close()
		t.Fatalf("expected CONNECT to unauthorized port %d to be refused", wrongPort)
	}

	// WL-09a: Regular HTTP JSON over CONNECT cage-loopback:<backendPort>.
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return sess.DialLoopbackContext(dctx, backendPort)
			},
		},
	}
	resp, err := httpClient.Get("http://localhost:" + strconv.Itoa(backendPort) + "/api/ping")
	if err != nil {
		t.Fatalf("tunneled HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"pong":true`) {
		t.Fatalf("unexpected HTTP response: %d %s", resp.StatusCode, string(body))
	}

	// WL-09b: Raw bidirectional HTTP 101 Upgrade: cage-sftp-v1 over WireGuard + mTLS + CONNECT!
	upConn, err := sess.DialLoopbackContext(ctx, backendPort)
	if err != nil {
		t.Fatalf("DialLoopbackContext for upgrade failed: %v", err)
	}
	defer upConn.Close()
	_, err = io.WriteString(upConn, "POST /api/projects/client-share HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: cage-sftp-v1\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(upConn)
	upResp, err := http.ReadResponse(br, &http.Request{Method: "POST"})
	if err != nil || upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got resp=%+v err=%v", upResp, err)
	}
	_, _ = io.WriteString(upConn, "hello-sftp-stream\n")
	echoLine, err := br.ReadString('\n')
	if err != nil || echoLine != "ECHO:hello-sftp-stream\n" {
		t.Fatalf("unexpected upgraded stream echo: %q err=%v", echoLine, err)
	}

	// WL-08: Revoking the peer must immediately reject new dials.
	stAfter, err := hostSrv.Status()
	if err != nil || len(stAfter.Peers) != 1 {
		t.Fatalf("expected 1 paired peer, got %+v", stAfter.Peers)
	}
	// Verify repeated disconnect -> reconnect cycles remain healthy on the host
	// UDP listener (regression guard for Windows WSAECONNRESET killing receive loop).
	_ = sess.Close()
	for round := 0; round < 3; round++ {
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
		reSess, rerr := DialHost(rctx, clientDir, hostID, paired.HostWGPub, paired.HostSPKIPin, paired.HostWGIP, paired.ClientWGIP, []string{localEP}, nil)
		rcancel()
		if rerr != nil {
			t.Fatalf("reconnect round %d failed: %v", round+1, rerr)
		}
		_ = reSess.Close()
	}

	if err := hostSrv.RevokePeer(stAfter.Peers[0].ID); err != nil {
		t.Fatalf("RevokePeer failed: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shortCancel()
	if _, err := DialHost(shortCtx, clientDir, hostID, paired.HostWGPub, paired.HostSPKIPin, paired.HostWGIP, paired.ClientWGIP, []string{localEP}, nil); err == nil {
		t.Fatalf("expected DialHost after revocation to fail")
	}
}

type fakeReceiveErrBind struct {
	conn.Bind
	openFailures int
	recvErr      error
}

func (f *fakeReceiveErrBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if f.openFailures > 0 {
		f.openFailures--
		return nil, 0, errors.New("ephemeral port collision")
	}
	return []conn.ReceiveFunc{
		func([][]byte, []int, []conn.Endpoint) (int, error) {
			return 0, f.recvErr
		},
	}, 43210, nil
}

func (f *fakeReceiveErrBind) Close() error { return nil }

func TestResilientBindWrapsTransientReceiveErrorsAndRetriesOpen(t *testing.T) {
	inner := &fakeReceiveErrBind{
		openFailures: 2,
		recvErr:      errors.New("simulated WSAECONNRESET"),
	}
	rb := &resilientBind{Bind: inner}
	fns, port, err := rb.Open(0)
	if err != nil || port != 43210 || len(fns) != 1 {
		t.Fatalf("expected resilientBind.Open(0) to retry and succeed, got port=%d len=%d err=%v", port, len(fns), err)
	}
	_, rerr := fns[0](nil, nil, nil)
	var netErr net.Error
	if !errors.As(rerr, &netErr) || !netErr.Temporary() {
		t.Fatalf("expected non-closed receive error to be wrapped as temporary net.Error, got %T %v", rerr, rerr)
	}
	if err := rb.Close(); err != nil {
		t.Fatal(err)
	}
	_, closedErr := fns[0](nil, nil, nil)
	if !errors.Is(closedErr, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close(), got %v", closedErr)
	}
}

func TestSubnetBroadcastIP(t *testing.T) {
	cases := []struct {
		cidr string
		want string
	}{
		{"192.168.1.42/24", "192.168.1.255"},
		{"10.0.12.5/16", "10.0.255.255"},
		{"172.16.0.10/20", "172.16.15.255"},
		{"192.168.1.5/32", ""},
		{"192.168.1.5/31", ""},
		{"fe80::1/64", ""},
	}
	for _, tc := range cases {
		ip, ipNet, err := net.ParseCIDR(tc.cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", tc.cidr, err)
		}
		ipNet.IP = ip
		got := subnetBroadcastIP(ipNet)
		if tc.want == "" {
			if got != nil {
				t.Fatalf("subnetBroadcastIP(%q) = %v, want nil", tc.cidr, got)
			}
			continue
		}
		if got == nil || got.String() != tc.want {
			t.Fatalf("subnetBroadcastIP(%q) = %v, want %s", tc.cidr, got, tc.want)
		}
	}
}
