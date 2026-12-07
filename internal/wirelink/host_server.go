package wirelink

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EntryPayload is the wire representation of workbench.RemoteEntry returned by
// POST /v1/entry over an authenticated mTLS + WireGuard channel.
type EntryPayload struct {
	APIProtocol  int             `json:"api_protocol"`
	InstanceID   string          `json:"instance_id"`
	Version      string          `json:"version"`
	Platform     string          `json:"platform"`
	Runtime      string          `json:"runtime"`
	Origin       string          `json:"origin"`
	Ticket       string          `json:"ticket,omitempty"`
	RemoteView   string          `json:"remote_view,omitempty"`
	Capabilities map[string]bool `json:"capabilities"`
}

// HostCallbacks decouples internal/wirelink from internal/workbench so wirelink
// has zero imports from workbench or any Sacred Core package.
type HostCallbacks struct {
	InstanceID    func() string
	HostName      func() string
	Entry         func() (EntryPayload, error)
	LoopbackPort  func() (int, error)
	OnPeerPaired  func(PeerRecord)
	OnPeerRevoked func(PeerRecord)
}

type activePairing struct {
	payload        PairingPayload
	view           PairingView
	ephemClientPub string
	expiresAt      time.Time
	consumed       bool
}

const touchPeerThrottle = 60 * time.Second

// HostServer serves the authenticated mTLS 1.3 control + loopback tunnel endpoints
// (POST /v1/entry, CONNECT cage-loopback:<port>) and the temporary one-time
// pairing endpoint (POST /wirelink/pair).
type HostServer struct {
	store     *HostStore
	fileRoots *TransferRootStore
	callbacks HostCallbacks

	mu           sync.Mutex
	cfg          HostConfig
	identity     *TLSIdentity
	pairing      *activePairing
	onlinePeers    map[string]int                   // spkiPin -> active conn count
	activeConns    map[string]map[net.Conn]struct{} // spkiPin -> live conns for instant revocation
	peerTransports map[string]*http.Transport       // peerID -> cached outbound mTLS transport to companion
	lastTouched    map[string]time.Time             // spkiPin -> last disk persist time
	mainListener net.Listener
	pairListener net.Listener
	mainHTTP     *http.Server
	pairHTTP     *http.Server
	discovery    *DiscoveryResponder
	wgTransport  HostTransport
	cancel       context.CancelFunc
	runCtx       context.Context
	running      bool
	bgWG         sync.WaitGroup
}

// HostTransport abstracts the underlying WireGuard userspace listener so
// HostServer can run over userspace wireguard-go in production or loopback TCP
// in isolated unit tests.
type HostTransport interface {
	ListenPort() int
	MainListener() net.Listener
	PairListener() net.Listener
	SyncPeers(peers []PeerRecord) error
	// SetPairingPeer temporarily authorizes a single-use ephemeral client WG public key
	// on the reserved pairing tunnel IP (10.207.0.254/32) during a 5-minute pairing window.
	SetPairingPeer(ephemClientWGPub, psk string) error
	// ClearPairingPeer removes the ephemeral pairing peer. If expectedPub is non-empty,
	// it only removes the peer if it still matches expectedPub.
	ClearPairingPeer(expectedPub string) error
	Close() error
}

// HostTransportFactory constructs a HostTransport for the given HostConfig.
type HostTransportFactory func(cfg HostConfig) (HostTransport, error)

// HostStatus is returned by GET /api/wirelink/host.
type HostStatus struct {
	Enabled       bool         `json:"enabled"`
	Running       bool         `json:"running"`
	ListenPort    int          `json:"listen_port"`
	Endpoints     []string     `json:"endpoints"`
	HostName      string       `json:"host_name"`
	InstanceID    string       `json:"instance_id"`
	HostSPKIPin   string       `json:"host_spki_pin"`
	Peers         []PublicPeer `json:"peers"`
	ActivePairing *PairingView `json:"active_pairing"`
}

// NewHostServer creates a new HostServer backed by profileDir.
func NewHostServer(profileDir string, cb HostCallbacks) *HostServer {
	return &HostServer{
		store:       NewHostStore(profileDir),
		fileRoots:   NewTransferRootStore(profileDir),
		callbacks:   cb,
		onlinePeers:    make(map[string]int),
		activeConns:    make(map[string]map[net.Conn]struct{}),
		peerTransports: make(map[string]*http.Transport),
		lastTouched:    make(map[string]time.Time),
	}
}

// FileRoots returns the host's explicit TransferRootStore.
func (h *HostServer) FileRoots() *TransferRootStore { return h.fileRoots }

func (h *HostServer) hostName() string {
	if h.callbacks.HostName != nil {
		if n := strings.TrimSpace(h.callbacks.HostName()); n != "" {
			return n
		}
	}
	if n, err := os.Hostname(); err == nil && strings.TrimSpace(n) != "" {
		return strings.TrimSuffix(strings.TrimSpace(n), ".local")
	}
	return "Cage-Host"
}

func (h *HostServer) instanceID() string {
	if h.callbacks.InstanceID != nil {
		return h.callbacks.InstanceID()
	}
	return ""
}

// StartIfEnabled starts the WireLink host if wirelink-host.json has enabled=true.
func (h *HostServer) StartIfEnabled(factory HostTransportFactory) error {
	cfg, err := h.store.LoadOrInit()
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	return h.Start(factory)
}

// Start brings up the WireGuard/transport listeners, mTLS 1.3 servers, and LAN discovery responder.
func (h *HostServer) Start(factory HostTransportFactory) error {
	cfg, err := h.store.LoadOrInit()
	if err != nil {
		return err
	}
	id, err := NewTLSIdentityFromSeed(cfg.HostEd25519Seed)
	if err != nil {
		return err
	}
	if factory == nil {
		factory = defaultHostTransportFactory
	}

	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		return nil
	}
	h.cfg = cfg
	h.identity = id
	h.mu.Unlock()

	tr, err := factory(cfg)
	if err != nil {
		return fmt.Errorf("start wirelink transport: %w", err)
	}
	if err := tr.SyncPeers(cfg.Peers); err != nil {
		_ = tr.Close()
		return fmt.Errorf("sync wirelink peers: %w", err)
	}

	mainTLS, err := ServerTLSConfig(id, h.isPeerAllowed)
	if err != nil {
		_ = tr.Close()
		return err
	}
	pairTLS, err := PairingServerTLSConfig(id)
	if err != nil {
		_ = tr.Close()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	mainLn := &verifiedTLSListener{
		Listener: tls.NewListener(tr.MainListener(), mainTLS),
		host:     h,
		track:    true,
	}
	pairLn := &verifiedTLSListener{
		Listener: tls.NewListener(tr.PairListener(), pairTLS),
		host:     h,
		track:    false,
	}

	connCtx := func(base context.Context, c net.Conn) context.Context {
		if vc, ok := c.(*verifiedConn); ok {
			return context.WithValue(base, verifiedConnCtxKey{}, vc)
		}
		return base
	}
	mainSrv := &http.Server{
		Handler:           http.HandlerFunc(h.handleMain),
		ReadHeaderTimeout: 15 * time.Second,
		ConnContext:       connCtx,
	}
	pairSrv := &http.Server{
		Handler:           http.HandlerFunc(h.handlePair),
		ReadHeaderTimeout: 15 * time.Second,
		ConnContext:       connCtx,
	}

	disc, _ := StartDiscoveryResponder(ctx, func() (DiscoveryAnnouncement, bool) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if !h.running || h.identity == nil {
			return DiscoveryAnnouncement{}, false
		}
		inst := h.instanceID()
		if len(inst) > 12 {
			inst = inst[:12]
		}
		spki := h.identity.Pin
		if len(spki) > 19 {
			spki = spki[:19]
		}
		pairOpen := h.pairing != nil && !h.pairing.consumed && time.Now().Before(h.pairing.expiresAt)
		return DiscoveryAnnouncement{
			Name:           h.hostName(),
			InstancePrefix: inst,
			SPKIPrefix:     spki,
			WGPort:         tr.ListenPort(),
			PairingOpen:    pairOpen,
		}, true
	})

	h.mu.Lock()
	h.wgTransport = tr
	h.mainListener = mainLn
	h.pairListener = pairLn
	h.mainHTTP = mainSrv
	h.pairHTTP = pairSrv
	h.discovery = disc
	h.cancel = cancel
	h.runCtx = ctx
	h.running = true
	h.mu.Unlock()

	go func() { _ = mainSrv.Serve(mainLn) }()
	go func() { _ = pairSrv.Serve(pairLn) }()
	return nil
}

// Stop shuts down listeners, discovery, and active client connections cleanly.
func (h *HostServer) Stop() {
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return
	}
	h.running = false
	cancel := h.cancel
	mainSrv := h.mainHTTP
	pairSrv := h.pairHTTP
	disc := h.discovery
	tr := h.wgTransport
	conns := h.drainAllConnsLocked()
	var peerTrs []*http.Transport
	for id, pt := range h.peerTransports {
		peerTrs = append(peerTrs, pt)
		delete(h.peerTransports, id)
	}
	h.pairing = nil
	h.cancel = nil
	h.runCtx = nil
	h.mainHTTP = nil
	h.pairHTTP = nil
	h.discovery = nil
	h.wgTransport = nil
	h.mu.Unlock()

	for _, pt := range peerTrs {
		pt.CloseIdleConnections()
	}

	if cancel != nil {
		cancel()
	}
	if disc != nil {
		disc.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if mainSrv != nil {
		_ = mainSrv.Close()
	}
	if pairSrv != nil {
		_ = pairSrv.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
	h.bgWG.Wait()
}

// SetEnabled persists enabled/listenPort and starts or stops the host accordingly.
func (h *HostServer) SetEnabled(enabled bool, listenPort int, factory HostTransportFactory) (HostStatus, error) {
	_, err := h.store.SetEnabled(enabled, listenPort)
	if err != nil {
		return HostStatus{}, err
	}
	if enabled {
		if err := h.Start(factory); err != nil {
			return HostStatus{}, err
		}
	} else {
		h.Stop()
	}
	return h.Status()
}

// StartPairing opens a 5-minute single-use pairing window and returns the pairing code + QR.
func (h *HostServer) StartPairing() (PairingView, error) {
	h.mu.Lock()
	if !h.running || h.identity == nil || h.wgTransport == nil {
		h.mu.Unlock()
		return PairingView{}, errors.New("请先开启「允许其他副机连入本机主机」开关")
	}
	cfg := h.cfg
	id := h.identity
	tr := h.wgTransport
	h.mu.Unlock()

	inst := h.instanceID()
	if len(inst) != 64 {
		return PairingView{}, errors.New("主机实例身份尚未就绪")
	}
	ephemClientWG, err := GenerateWGKeyPair()
	if err != nil {
		return PairingView{}, err
	}
	hostWGPub, err := WGPublicFromPrivate(cfg.HostWGPrivateKey)
	if err != nil {
		return PairingView{}, err
	}
	pairSecret, err := GeneratePairSecret()
	if err != nil {
		return PairingView{}, err
	}
	psk, err := GeneratePSK()
	if err != nil {
		return PairingView{}, err
	}
	clientIP, err := AllocateClientIP(cfg.Peers)
	if err != nil {
		return PairingView{}, err
	}
	eps := LocalEndpointHints(tr.ListenPort())
	exp := time.Now().Add(PairingTTL)
	payload := PairingPayload{
		Version:          1,
		HostName:         h.hostName(),
		InstanceID:       inst,
		PairWGPubKey:     hostWGPub,
		PairClientWGPriv: ephemClientWG.PrivateKey,
		HostSPKIPin:      id.Pin,
		PairSecret:       pairSecret,
		PSK:              psk,
		Endpoints:        eps,
		ClientWGIP:       clientIP,
		ExpiresAt:        exp.Unix(),
	}
	view, err := EncodePairing(payload)
	if err != nil {
		return PairingView{}, err
	}
	if err := tr.SetPairingPeer(ephemClientWG.PublicKey, psk); err != nil {
		return PairingView{}, fmt.Errorf("configure pairing tunnel: %w", err)
	}
	h.mu.Lock()
	h.pairing = &activePairing{
		payload:        payload,
		view:           view,
		ephemClientPub: ephemClientWG.PublicKey,
		expiresAt:      exp,
	}
	h.mu.Unlock()
	return view, nil
}

// CancelPairing invalidates any active pairing window.
func (h *HostServer) CancelPairing() {
	h.mu.Lock()
	var ephemPub string
	if h.pairing != nil {
		ephemPub = h.pairing.ephemClientPub
	}
	h.pairing = nil
	tr := h.wgTransport
	h.mu.Unlock()
	if tr != nil {
		_ = tr.ClearPairingPeer(ephemPub)
	}
}

// RevokePeer deletes a paired client, removes it from WireGuard, and immediately
// terminates all of its active connections.
func (h *HostServer) RevokePeer(id string) error {
	removed, updatedCfg, err := h.store.RemovePeer(id)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.cfg = updatedCfg
	tr := h.wgTransport
	conns := h.drainPeerConnsLocked(removed.SPKIPin)
	peerTr := h.peerTransports[id]
	delete(h.peerTransports, id)
	h.mu.Unlock()

	if peerTr != nil {
		peerTr.CloseIdleConnections()
	}

	for _, c := range conns {
		_ = c.Close()
	}
	if tr != nil {
		_ = tr.SyncPeers(updatedCfg.Peers)
	}
	if h.callbacks.OnPeerRevoked != nil {
		h.callbacks.OnPeerRevoked(removed)
	}
	return nil
}

// RunContext returns the active server lifetime context (cancelled on Stop).
func (h *HostServer) RunContext() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.runCtx != nil {
		return h.runCtx
	}
	return context.Background()
}

// PeerFileClient returns a *FileClient connected over the existing WireGuard
// tunnel + mTLS 1.3 (strictly pinned to the companion's Ed25519 SPKI pin) to
// the specified paired companion's /v1/files/* service.
func (h *HostServer) PeerFileClient(peerID string) (*FileClient, PeerRecord, error) {
	h.mu.Lock()
	if !h.running || h.identity == nil || h.wgTransport == nil {
		h.mu.Unlock()
		return nil, PeerRecord{}, errors.New("多机协同服务未开启")
	}
	dialer, ok := h.wgTransport.(PeerDialer)
	if !ok {
		h.mu.Unlock()
		return nil, PeerRecord{}, errors.New("当前传输通道不支持从主机反向连接副机")
	}
	var peer PeerRecord
	found := false
	for _, p := range h.cfg.Peers {
		if p.ID == peerID {
			peer = p
			found = true
			break
		}
	}
	if !found {
		h.mu.Unlock()
		return nil, PeerRecord{}, errors.New("未找到已配对副机或权限已撤销")
	}
	if peer.WGIP == "" {
		h.mu.Unlock()
		return nil, PeerRecord{}, errors.New("副机缺少隧道地址，请重新配对")
	}
	if existing := h.peerTransports[peer.ID]; existing != nil {
		h.mu.Unlock()
		return NewFileClient(&http.Client{Transport: existing}), peer, nil
	}
	hostID := h.identity
	h.mu.Unlock()

	tlsCfg, err := ClientTLSConfig(hostID, peer.SPKIPin)
	if err != nil {
		return nil, PeerRecord{}, err
	}
	peerAddr := net.JoinHostPort(peer.WGIP, strconv.Itoa(HostTunnelPort))
	pt := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			if !h.isPeerAllowed(peer.SPKIPin) {
				return nil, errors.New("副机权限已被撤销")
			}
			raw, derr := dialer.DialPeerContext(dctx, peerAddr)
			if derr != nil {
				return nil, fmt.Errorf("无法连接副机「%s」，请确认副机已保持连接：%w", peer.Name, derr)
			}
			tc := tls.Client(raw, tlsCfg.Clone())
			if herr := tc.HandshakeContext(dctx); herr != nil {
				_ = raw.Close()
				return nil, fmt.Errorf("副机身份校验失败：%w", herr)
			}
			return tc, nil
		},
	}

	h.mu.Lock()
	stillAllowed := false
	for _, p := range h.cfg.Peers {
		if p.ID == peer.ID && EqualSecret(p.SPKIPin, peer.SPKIPin) {
			stillAllowed = true
			break
		}
	}
	if !h.running || !stillAllowed {
		h.mu.Unlock()
		pt.CloseIdleConnections()
		return nil, PeerRecord{}, errors.New("副机已断开或已被撤销")
	}
	if existing := h.peerTransports[peer.ID]; existing != nil {
		h.mu.Unlock()
		pt.CloseIdleConnections()
		return NewFileClient(&http.Client{Transport: existing}), peer, nil
	}
	h.peerTransports[peer.ID] = pt
	h.mu.Unlock()
	return NewFileClient(&http.Client{Transport: pt}), peer, nil
}

// Status returns the current redacted status for GET /api/wirelink/host.
func (h *HostServer) Status() (HostStatus, error) {
	cfg, err := h.store.LoadOrInit()
	if err != nil {
		return HostStatus{}, err
	}
	id, err := NewTLSIdentityFromSeed(cfg.HostEd25519Seed)
	if err != nil {
		return HostStatus{}, err
	}
	h.mu.Lock()
	running := h.running
	port := cfg.ListenPort
	if h.wgTransport != nil {
		port = h.wgTransport.ListenPort()
	}
	var activePair *PairingView
	if h.pairing != nil && !h.pairing.consumed && time.Now().Before(h.pairing.expiresAt) {
		v := h.pairing.view
		activePair = &v
	}
	peers := make([]PublicPeer, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		peers = append(peers, p.Public(h.onlinePeers[p.SPKIPin] > 0))
	}
	h.mu.Unlock()

	return HostStatus{
		Enabled:       cfg.Enabled,
		Running:       running,
		ListenPort:    port,
		Endpoints:     LocalEndpointHints(port),
		HostName:      h.hostName(),
		InstanceID:    h.instanceID(),
		HostSPKIPin:   id.Pin,
		Peers:         peers,
		ActivePairing: activePair,
	}, nil
}

func (h *HostServer) isPeerAllowed(pin string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.cfg.Peers {
		if EqualSecret(p.SPKIPin, pin) {
			return true
		}
	}
	return false
}

func (h *HostServer) registerConn(pin string, c net.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.activeConns[pin] == nil {
		h.activeConns[pin] = make(map[net.Conn]struct{})
	}
	h.activeConns[pin][c] = struct{}{}
	h.onlinePeers[pin]++
}

func (h *HostServer) unregisterConn(pin string, c net.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.activeConns[pin]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(h.activeConns, pin)
		}
	}
	if h.onlinePeers[pin] > 0 {
		h.onlinePeers[pin]--
		if h.onlinePeers[pin] == 0 {
			delete(h.onlinePeers, pin)
		}
	}
}

func (h *HostServer) drainPeerConnsLocked(pin string) []net.Conn {
	m := h.activeConns[pin]
	delete(h.activeConns, pin)
	delete(h.onlinePeers, pin)
	out := make([]net.Conn, 0, len(m))
	for c := range m {
		out = append(out, c)
	}
	return out
}

func (h *HostServer) drainAllConnsLocked() []net.Conn {
	var out []net.Conn
	for pin := range h.activeConns {
		out = append(out, h.drainPeerConnsLocked(pin)...)
	}
	return out
}

func (h *HostServer) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/wirelink/pair" {
		http.NotFound(w, r)
		return
	}
	clientPin, ok := peerPinFromContext(r.Context())
	if !ok || clientPin == "" {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	var req PairingRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid pairing request", http.StatusBadRequest)
		return
	}
	if !EqualSecret(req.ClientSPKIPin, clientPin) {
		http.Error(w, "client SPKI pin mismatch", http.StatusForbidden)
		return
	}

	h.mu.Lock()
	active := h.pairing
	if active == nil || active.consumed {
		h.mu.Unlock()
		http.Error(w, "配对窗口已关闭或已使用，请在主机重新生成配对码", http.StatusGone)
		return
	}
	if time.Now().After(active.expiresAt) {
		ephemPub := active.ephemClientPub
		h.pairing = nil
		tr := h.wgTransport
		h.mu.Unlock()
		if tr != nil {
			_ = tr.ClearPairingPeer(ephemPub)
		}
		http.Error(w, "配对码已超过 5 分钟有效期，请在主机重新生成配对码", http.StatusGone)
		return
	}
	if !EqualSecret(req.PairSecret, active.payload.PairSecret) {
		h.mu.Unlock()
		http.Error(w, "配对密钥校验失败", http.StatusForbidden)
		return
	}
	// Consume immediately to prevent any replay race.
	active.consumed = true
	ephemPub := active.ephemClientPub
	h.pairing = nil
	psk := active.payload.PSK
	clientIP := active.payload.ClientWGIP
	cfg := h.cfg
	id := h.identity
	tr := h.wgTransport
	h.mu.Unlock()

	rec, updatedCfg, err := h.store.AddPeer(req.ClientName, req.ClientOS, req.ClientWGPub, psk, clientIP, clientPin)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	hostPub, err := WGPublicFromPrivate(cfg.HostWGPrivateKey)
	if err != nil {
		http.Error(w, "host key error", http.StatusInternalServerError)
		return
	}

	h.mu.Lock()
	h.cfg = updatedCfg
	h.mu.Unlock()
	if tr != nil {
		// Sync the newly added permanent peer first; clear the ephemeral pairing
		// peer AFTER flushing the HTTP 200 response so the response packets can
		// traverse the pairing WireGuard tunnel cleanly. Replay is already blocked
		// because active.consumed was set to true under h.mu above.
		_ = tr.SyncPeers(updatedCfg.Peers)
	}
	if h.callbacks.OnPeerPaired != nil {
		h.callbacks.OnPeerPaired(rec)
	}

	port := updatedCfg.ListenPort
	if tr != nil {
		port = tr.ListenPort()
	}
	resp := PairingResponse{
		HostName:    h.hostName(),
		Platform:    runtime.GOOS,
		InstanceID:  h.instanceID(),
		HostWGPub:   hostPub,
		HostSPKIPin: id.Pin,
		HostWGIP:    updatedCfg.HostWGIP,
		ClientWGIP:  rec.WGIP,
		Endpoints:   LocalEndpointHints(port),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if tr != nil {
		h.mu.Lock()
		running := h.running
		runCtx := h.runCtx
		if running {
			h.bgWG.Add(1)
		}
		h.mu.Unlock()
		if running {
			go func() {
				defer h.bgWG.Done()
				timer := time.NewTimer(300 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					_ = tr.ClearPairingPeer(ephemPub)
				case <-runCtx.Done():
					return
				}
			}()
		}
	}
}

func (h *HostServer) touchPeerThrottled(pin string) {
	now := time.Now()
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return
	}
	if prev, ok := h.lastTouched[pin]; ok && now.Sub(prev) < touchPeerThrottle {
		h.mu.Unlock()
		return
	}
	h.lastTouched[pin] = now
	h.bgWG.Add(1)
	h.mu.Unlock()
	go func() {
		defer h.bgWG.Done()
		h.store.TouchPeer(pin)
	}()
}

func (h *HostServer) handleMain(w http.ResponseWriter, r *http.Request) {
	clientPin, ok := peerPinFromContext(r.Context())
	if !ok || !h.isPeerAllowed(clientPin) {
		http.Error(w, "unauthorized peer", http.StatusForbidden)
		return
	}
	h.touchPeerThrottled(clientPin)

	if r.Method == http.MethodPost && r.URL.Path == "/v1/entry" {
		if h.callbacks.Entry == nil {
			http.Error(w, "entry unavailable", http.StatusServiceUnavailable)
			return
		}
		entry, err := h.callbacks.Entry()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entry)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/v1/files/") {
		h.handleFiles(w, r)
		return
	}

	if r.Method == http.MethodConnect {
		h.handleConnectLoopback(w, r)
		return
	}

	http.NotFound(w, r)
}

// handleConnectLoopback strictly permits CONNECT cage-loopback:<port> where
// <port> MUST exactly match the active local cage serve port. Any other host
// or port is unconditionally rejected (WL-06).
func (h *HostServer) handleConnectLoopback(w http.ResponseWriter, r *http.Request) {
	if h.callbacks.LoopbackPort == nil {
		http.Error(w, "loopback target unavailable", http.StatusServiceUnavailable)
		return
	}
	expectedPort, err := h.callbacks.LoopbackPort()
	if err != nil || expectedPort < 1 || expectedPort > 65535 {
		http.Error(w, "loopback target unavailable", http.StatusServiceUnavailable)
		return
	}
	targetHost, targetPortStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusForbidden)
		return
	}
	targetPort, err := strconv.Atoi(targetPortStr)
	if err != nil || targetHost != "cage-loopback" || targetPort != expectedPort {
		http.Error(w, "CONNECT target refused", http.StatusForbidden)
		return
	}

	upstream, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(expectedPort)), 10*time.Second)
	if err != nil {
		http.Error(w, "failed to reach local Cage service", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	clientConn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buf.Flush() != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, buf.Reader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		done <- struct{}{}
	}()
	<-done
}

type verifiedConnCtxKey struct{}

func peerPinFromContext(ctx context.Context) (string, bool) {
	vc, ok := ctx.Value(verifiedConnCtxKey{}).(*verifiedConn)
	if !ok || vc == nil {
		return "", false
	}
	pin := vc.peerPin()
	return pin, pin != ""
}

// verifiedTLSListener wraps accepted *tls.Conn without blocking Accept() on
// handshakes. Each connection completes its mTLS 1.3 handshake (enforcing ALPN
// cage-wirelink/1 and SPKI pin verification) on its own net/http goroutine.
type verifiedTLSListener struct {
	net.Listener
	host  *HostServer
	track bool
}

func (l *verifiedTLSListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			_ = c.Close()
			continue
		}
		return &verifiedConn{Conn: tc, tc: tc, host: l.host, track: l.track}, nil
	}
}

type verifiedConn struct {
	net.Conn
	tc        *tls.Conn
	host      *HostServer
	track     bool
	hsOnce    sync.Once
	hsErr     error
	mu        sync.Mutex
	pin       string
	closeOnce sync.Once
}

func (c *verifiedConn) ensureHandshake() error {
	c.hsOnce.Do(func() {
		_ = c.tc.SetDeadline(time.Now().Add(15 * time.Second))
		err := c.tc.Handshake()
		_ = c.tc.SetDeadline(time.Time{})
		var pin string
		if err == nil {
			pin, err = extractPeerPin(c.tc.ConnectionState())
		}
		c.hsErr = err
		if err != nil {
			_ = c.tc.Close()
			return
		}
		c.mu.Lock()
		c.pin = pin
		c.mu.Unlock()
		if c.track {
			c.host.registerConn(pin, c.tc)
		}
	})
	return c.hsErr
}

func (c *verifiedConn) peerPin() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pin
}

func (c *verifiedConn) Read(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.tc.Read(p)
}

func (c *verifiedConn) Write(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.tc.Write(p)
}

func (c *verifiedConn) Close() error {
	err := c.tc.Close()
	if c.track {
		c.closeOnce.Do(func() {
			if pin := c.peerPin(); pin != "" {
				c.host.unregisterConn(pin, c.tc)
			}
		})
	}
	return err
}
