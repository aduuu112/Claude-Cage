package wirelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClientTransport abstracts dialing into the host's userspace WireGuard
// netstack (either via wireguard-go netstack in production or loopback TCP in tests).
type ClientTransport interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

// ClientTransportConfig describes the peer parameters for bringing up a client WireGuard tunnel.
type ClientTransportConfig struct {
	ClientWGPrivateKey string
	ClientWGIP         string
	HostWGPublicKey    string
	HostWGIP           string
	PSK                string
	Endpoints          []string
}

// ClientTransportFactory constructs a ClientTransport.
type ClientTransportFactory func(ctx context.Context, cfg ClientTransportConfig) (ClientTransport, error)

// TunnelSession represents an authenticated WireLink connection to a host.
// Its DialLoopbackContext can be plugged directly into remotehost's http.Transport.
type TunnelSession struct {
	Entry         EntryPayload
	transport     ClientTransport
	tlsCfg        *tls.Config
	hostAddr      string
	fileLn        net.Listener
	fileSrv       *http.Server
	httpMu        sync.Mutex
	httpTransport *http.Transport
	httpClient    *http.Client
	closeOnce     sync.Once
}

// Close tears down idle HTTP connections, the companion file-transfer listener,
// and the underlying userspace WireGuard transport.
func (s *TunnelSession) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		if s.fileSrv != nil {
			_ = s.fileSrv.Close()
		}
		if s.fileLn != nil {
			_ = s.fileLn.Close()
		}
		s.httpMu.Lock()
		ht := s.httpTransport
		s.httpMu.Unlock()
		if ht != nil {
			ht.CloseIdleConnections()
		}
		if s.transport != nil {
			err = s.transport.Close()
		}
	})
	return err
}

// HTTPClient returns a shared *http.Client that talks directly to the host's
// WireLink mTLS 1.3 control & file-transfer endpoints (https://cage-wirelink.internal),
// bypassing the Debian VM and Mihomo proxy completely.
func (s *TunnelSession) HTTPClient() *http.Client {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	if s.httpClient != nil {
		return s.httpClient
	}
	s.httpTransport = &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			raw, derr := s.transport.DialContext(dctx, "tcp", s.hostAddr)
			if derr != nil {
				return nil, derr
			}
			tc := tls.Client(raw, s.tlsCfg.Clone())
			if herr := tc.HandshakeContext(dctx); herr != nil {
				_ = raw.Close()
				return nil, herr
			}
			return tc, nil
		},
	}
	s.httpClient = &http.Client{Transport: s.httpTransport}
	return s.httpClient
}

// DialLoopbackContext opens a fresh mTLS 1.3 + HTTP CONNECT tunnel to the
// host's loopback cage serve port. Suitable as http.Transport.DialContext.
func (s *TunnelSession) DialLoopbackContext(ctx context.Context, port int) (net.Conn, error) {
	raw, err := s.transport.DialContext(ctx, "tcp", s.hostAddr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, s.tlsCfg.Clone())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("wirelink mTLS handshake: %w", err)
	}
	target := net.JoinHostPort("cage-loopback", strconv.Itoa(port))
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if d, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(d)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("wirelink CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("wirelink CONNECT refused: HTTP %d", resp.StatusCode)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: tlsConn, r: br}, nil
	}
	return tlsConn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// perEndpointTimeout bounds how long a non-final candidate endpoint may stall
// before failing over to the next candidate address (e.g. stale LAN IP -> live Wi-Fi IP).
func perEndpointTimeout(ctx context.Context, idx, total int) (context.Context, context.CancelFunc) {
	if idx >= total-1 {
		return context.WithCancel(ctx)
	}
	budget := 4500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		share := rem / time.Duration(total-idx)
		if share > 0 && share < budget {
			budget = share
		}
		if budget < 1500*time.Millisecond && rem > 1500*time.Millisecond {
			budget = 1500 * time.Millisecond
		}
	}
	return context.WithTimeout(ctx, budget)
}

// RedeemPairing redeems a one-time pairing code against the host over a
// temporary WireGuard + mTLS 1.3 channel, trying candidate endpoints in order
// until one succeeds, and returning the permanent peer details and PSK.
func RedeemPairing(
	ctx context.Context,
	clientProfileDir string,
	pairCode string,
	endpointOverride string,
	clientName string,
	factory ClientTransportFactory,
) (PairingResponse, string, error) {
	payload, err := DecodePairing(pairCode, time.Now())
	if err != nil {
		return PairingResponse{}, "", err
	}
	store := NewClientStore(clientProfileDir)
	idData, err := store.LoadOrInitIdentity()
	if err != nil {
		return PairingResponse{}, "", err
	}
	clientWGPub, err := WGPublicFromPrivate(idData.ClientWGPrivateKey)
	if err != nil {
		return PairingResponse{}, "", err
	}
	tlsID, err := NewTLSIdentityFromSeed(idData.ClientEd25519Seed)
	if err != nil {
		return PairingResponse{}, "", err
	}
	tlsCfg, err := ClientTLSConfig(tlsID, payload.HostSPKIPin)
	if err != nil {
		return PairingResponse{}, "", err
	}

	endpoints := mergeEndpoints(endpointOverride, payload.Endpoints)
	if len(endpoints) == 0 {
		return PairingResponse{}, "", errors.New("配对码未包含可用地址，请手动填写主机内网地址（如 192.168.x.x:51829）")
	}
	if factory == nil {
		factory = defaultClientTransportFactory
	}

	if strings.TrimSpace(clientName) == "" {
		if h, herr := os.Hostname(); herr == nil && strings.TrimSpace(h) != "" {
			clientName = strings.TrimSpace(h)
		} else {
			clientName = "协同副机"
		}
	}
	reqBody, err := json.Marshal(PairingRequest{
		PairSecret:    payload.PairSecret,
		ClientName:    clientName,
		ClientOS:      runtime.GOOS,
		ClientWGPub:   clientWGPub,
		ClientSPKIPin: tlsID.Pin,
	})
	if err != nil {
		return PairingResponse{}, "", err
	}

	pairAddr := net.JoinHostPort(HostTunnelIP, strconv.Itoa(PairTunnelPort))
	var lastErr error
	for idx, ep := range endpoints {
		if ctx.Err() != nil {
			break
		}
		tryCtx, cancelTry := perEndpointTimeout(ctx, idx, len(endpoints))
		out, fatal, aerr := attemptRedeemEndpoint(tryCtx, ep, pairAddr, payload, tlsCfg, reqBody, endpoints, factory)
		cancelTry()
		if aerr == nil {
			return out, payload.PSK, nil
		}
		lastErr = aerr
		if fatal {
			// Definitive host rejection (e.g., expired/consumed code or SPKI mismatch); do not retry other endpoints.
			return PairingResponse{}, "", aerr
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return PairingResponse{}, "", lastErr
}

func attemptRedeemEndpoint(
	ctx context.Context,
	ep string,
	pairAddr string,
	payload PairingPayload,
	tlsCfg *tls.Config,
	reqBody []byte,
	allEndpoints []string,
	factory ClientTransportFactory,
) (PairingResponse, bool, error) {
	tr, err := factory(ctx, ClientTransportConfig{
		ClientWGPrivateKey: payload.PairClientWGPriv,
		ClientWGIP:         PairingClientTunnelIP,
		HostWGPublicKey:    payload.PairWGPubKey,
		HostWGIP:           HostTunnelIP,
		PSK:                payload.PSK,
		Endpoints:          []string{ep},
	})
	if err != nil {
		return PairingResponse{}, false, fmt.Errorf("无法连接到主机，请确认两台电脑网络互通且主机未休眠：%w", err)
	}
	defer tr.Close()

	ht := &http.Transport{
		Proxy: nil,
		DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			raw, derr := tr.DialContext(dctx, "tcp", pairAddr)
			if derr != nil {
				return nil, fmt.Errorf("wg dial %s: %w", pairAddr, derr)
			}
			tc := tls.Client(raw, tlsCfg.Clone())
			if herr := tc.HandshakeContext(dctx); herr != nil {
				_ = raw.Close()
				return nil, fmt.Errorf("tls handshake: %w", herr)
			}
			return tc, nil
		},
	}
	defer ht.CloseIdleConnections()
	httpClient := &http.Client{Timeout: 20 * time.Second, Transport: ht}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://cage-wirelink.internal/wirelink/pair", bytes.NewReader(reqBody))
	if err != nil {
		return PairingResponse{}, true, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return PairingResponse{}, false, fmt.Errorf("配对连接中断，请确认主机 Cage 正在运行：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		text := strings.TrimSpace(string(msg))
		if text == "" {
			text = fmt.Sprintf("配对被主机拒绝（HTTP %d）", resp.StatusCode)
		}
		return PairingResponse{}, true, errors.New(text)
	}
	var out PairingResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&out); err != nil {
		return PairingResponse{}, true, errors.New("主机返回了无效的配对响应")
	}
	if len(out.Endpoints) == 0 {
		out.Endpoints = allEndpoints
	} else {
		// Prioritize the endpoint that actually succeeded so future reconnects are instant.
		out.Endpoints = mergeEndpoints(ep, out.Endpoints)
	}
	return out, false, nil
}

// DialHost connects to an already paired host, authenticating over
// WireGuard + mTLS 1.3 across candidate endpoints with automatic failover,
// fetches POST /v1/entry, and returns a live TunnelSession.
func DialHost(
	ctx context.Context,
	clientProfileDir string,
	hostID string,
	hostWGPub string,
	hostSPKIPin string,
	hostWGIP string,
	clientWGIP string,
	endpoints []string,
	factory ClientTransportFactory,
) (*TunnelSession, error) {
	store := NewClientStore(clientProfileDir)
	idData, err := store.LoadOrInitIdentity()
	if err != nil {
		return nil, err
	}
	psk, err := store.LoadPSK(hostID)
	if err != nil {
		return nil, err
	}
	tlsID, err := NewTLSIdentityFromSeed(idData.ClientEd25519Seed)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := ClientTLSConfig(tlsID, hostSPKIPin)
	if err != nil {
		return nil, err
	}
	if hostWGIP == "" {
		hostWGIP = HostTunnelIP
	}
	if factory == nil {
		factory = defaultClientTransportFactory
	}
	candidates := mergeEndpoints("", endpoints)
	if len(candidates) == 0 {
		return nil, errors.New("未配置主机 WireGuard 地址")
	}

	hostAddr := net.JoinHostPort(hostWGIP, strconv.Itoa(HostTunnelPort))
	var lastErr error
	for idx, ep := range candidates {
		if ctx.Err() != nil {
			break
		}
		tryCtx, cancelTry := perEndpointTimeout(ctx, idx, len(candidates))
		sess, fatal, aerr := attemptDialEndpoint(tryCtx, ep, hostAddr, ClientTransportConfig{
			ClientWGPrivateKey: idData.ClientWGPrivateKey,
			ClientWGIP:         clientWGIP,
			HostWGPublicKey:    hostWGPub,
			HostWGIP:           hostWGIP,
			PSK:                psk,
			Endpoints:          []string{ep},
		}, tlsCfg, tlsID, hostSPKIPin, clientProfileDir, factory)
		cancelTry()
		if aerr == nil {
			return sess, nil
		}
		lastErr = aerr
		if fatal {
			return nil, aerr
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, lastErr
}

func transferRootDirForProfile(profileDir string) string {
	cleaned := filepath.Clean(profileDir)
	if filepath.Base(cleaned) == "desktop-entry" {
		return filepath.Dir(cleaned)
	}
	return cleaned
}

func attemptDialEndpoint(
	ctx context.Context,
	ep string,
	hostAddr string,
	cfg ClientTransportConfig,
	tlsCfg *tls.Config,
	clientIdentity *TLSIdentity,
	hostSPKIPin string,
	clientProfileDir string,
	factory ClientTransportFactory,
) (*TunnelSession, bool, error) {
	tr, err := factory(ctx, cfg)
	if err != nil {
		return nil, false, fmt.Errorf("无法建立到主机的加密隧道：%w", err)
	}
	sess := &TunnelSession{
		transport: tr,
		tlsCfg:    tlsCfg,
		hostAddr:  hostAddr,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://cage-wirelink.internal/v1/entry", nil)
	if err != nil {
		_ = sess.Close()
		return nil, true, err
	}
	resp, err := sess.HTTPClient().Do(req)
	if err != nil {
		_ = sess.Close()
		return nil, false, fmt.Errorf("主机未响应入口握手，请确认主机 Cage 正在运行（%s）：%w", ep, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = sess.Close()
		text := strings.TrimSpace(string(msg))
		if text == "" {
			text = fmt.Sprintf("主机拒绝入口连接（HTTP %d）", resp.StatusCode)
		}
		return nil, true, errors.New(text)
	}
	var entry EntryPayload
	dec := json.NewDecoder(io.LimitReader(resp.Body, 32<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entry); err != nil {
		_ = sess.Close()
		return nil, true, errors.New("主机返回了无效的入口清单")
	}
	sess.Entry = entry

	// Expose companion's explicitly authorized TransferRoots back to the exact
	// paired host inside the private userspace WireGuard netstack over mTLS 1.3
	// so both host and companion have symmetric dual-pane file transfer.
	if listenerCap, ok := tr.(ClientListener); ok && cfg.ClientWGIP != "" && clientIdentity != nil && hostSPKIPin != "" && clientProfileDir != "" {
		if srvTLS, serr := ServerTLSConfig(clientIdentity, func(pin string) bool {
			return EqualSecret(pin, hostSPKIPin)
		}); serr == nil {
			if rawLn, lerr := listenerCap.ListenTCP(net.JoinHostPort(cfg.ClientWGIP, strconv.Itoa(HostTunnelPort))); lerr == nil {
				tlsLn := &verifiedTLSListener{Listener: tls.NewListener(rawLn, srvTLS), track: false}
				roots := NewTransferRootStore(transferRootDirForProfile(clientProfileDir))
				srv := &http.Server{
					Handler:           newFileTransferHandler(roots, nil),
					ReadHeaderTimeout: 15 * time.Second,
				}
				sess.fileLn = tlsLn
				sess.fileSrv = srv
				go func() { _ = srv.Serve(tlsLn) }()
			}
		}
	}
	return sess, false, nil
}

func mergeEndpoints(override string, list []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			return
		}
		if !strings.Contains(ep, ":") {
			ep = net.JoinHostPort(ep, strconv.Itoa(DefaultListenPort))
		}
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	add(override)
	for _, ep := range list {
		add(ep)
	}
	return out
}
