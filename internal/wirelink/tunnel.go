package wirelink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	// PairingClientTunnelIP is the reserved ephemeral client IP used ONLY during
	// the 5-minute one-time pairing handshake.
	PairingClientTunnelIP = "10.207.0.254"
	wireguardMTU          = 1420
)

type wgHostTransport struct {
	mu          sync.Mutex
	dev         *device.Device
	tnet        *netstack.Net
	mainLn      net.Listener
	pairLn      net.Listener
	listenPort  int
	hostPrivHex string
	peers       []PeerRecord
	pairPub     string
	pairPSK     string
	closed      bool
}

func defaultHostTransportFactory(cfg HostConfig) (HostTransport, error) {
	privHex, err := WGKeyToHex(cfg.HostWGPrivateKey)
	if err != nil {
		return nil, err
	}
	hostIPStr := cfg.HostWGIP
	if hostIPStr == "" {
		hostIPStr = HostTunnelIP
	}
	hostAddr, err := netip.ParseAddr(hostIPStr)
	if err != nil {
		return nil, fmt.Errorf("invalid host WG IP: %w", err)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{hostAddr}, nil, wireguardMTU)
	if err != nil {
		return nil, fmt.Errorf("create userspace WireGuard netstack: %w", err)
	}

	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	startPort := cfg.ListenPort
	if startPort <= 0 {
		startPort = DefaultListenPort
	}
	var chosenPort int
	var lastErr error
	// Try configured port, then fallback across +10 ports, or ephemeral port if 0 requested.
	candidates := make([]int, 0, 12)
	if cfg.ListenPort == 0 {
		candidates = append(candidates, 0)
	} else {
		for p := startPort; p <= startPort+10 && p <= 65535; p++ {
			candidates = append(candidates, p)
		}
	}
	for _, port := range candidates {
		uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", privHex, port)
		if err := dev.IpcSet(uapi); err != nil {
			lastErr = err
			continue
		}
		if err := dev.Up(); err != nil {
			lastErr = err
			continue
		}
		actual, err := readListenPort(dev)
		if err != nil || actual <= 0 {
			lastErr = errors.New("could not determine WireGuard UDP listen port")
			continue
		}
		chosenPort = actual
		lastErr = nil
		break
	}
	if lastErr != nil {
		dev.Close()
		return nil, fmt.Errorf("bind WireGuard UDP port: %w", lastErr)
	}

	mainLn, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(hostIPStr), Port: HostTunnelPort})
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("listen WireGuard main TCP: %w", err)
	}
	pairLn, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(hostIPStr), Port: PairTunnelPort})
	if err != nil {
		_ = mainLn.Close()
		dev.Close()
		return nil, fmt.Errorf("listen WireGuard pair TCP: %w", err)
	}

	return &wgHostTransport{
		dev:         dev,
		tnet:        tnet,
		mainLn:      mainLn,
		pairLn:      pairLn,
		listenPort:  chosenPort,
		hostPrivHex: privHex,
	}, nil
}

func readListenPort(dev *device.Device) (int, error) {
	out, err := dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(out, "\n") {
		if val, ok := strings.CutPrefix(line, "listen_port="); ok {
			return strconv.Atoi(strings.TrimSpace(val))
		}
	}
	return 0, errors.New("listen_port not found")
}

func (t *wgHostTransport) ListenPort() int            { return t.listenPort }
func (t *wgHostTransport) MainListener() net.Listener { return t.mainLn }
func (t *wgHostTransport) PairListener() net.Listener { return t.pairLn }

func (t *wgHostTransport) SyncPeers(peers []PeerRecord) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("transport closed")
	}
	oldPeers := t.peers
	t.peers = append([]PeerRecord(nil), peers...)
	return t.syncPeersDeltaLocked(oldPeers, t.peers)
}

func (t *wgHostTransport) SetPairingPeer(ephemClientWGPub, psk string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("transport closed")
	}
	prevPair := t.pairPub
	t.pairPub = ephemClientWGPub
	t.pairPSK = psk
	var b strings.Builder
	if prevPair != "" && prevPair != ephemClientWGPub {
		if prevHex, err := WGKeyToHex(prevPair); err == nil {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", prevHex)
		}
	}
	pubHex, err := WGKeyToHex(ephemClientWGPub)
	if err != nil {
		return err
	}
	pskHex, err := WGKeyToHex(psk)
	if err != nil {
		return err
	}
	fmt.Fprintf(&b, "public_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n", pubHex, pskHex, PairingClientTunnelIP)
	return t.dev.IpcSet(b.String())
}

func (t *wgHostTransport) ClearPairingPeer(expectedPub string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.pairPub == "" {
		return nil
	}
	if expectedPub != "" && t.pairPub != expectedPub {
		// A newer pairing session already replaced this ephemeral peer; leave it intact.
		return nil
	}
	prevHex, err := WGKeyToHex(t.pairPub)
	t.pairPub = ""
	t.pairPSK = ""
	if err != nil {
		return nil
	}
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", prevHex))
}

// syncPeersDeltaLocked updates only added/changed/removed peers so unrelated
// active WireGuard sessions (including an in-flight pairing response) are never interrupted.
func (t *wgHostTransport) syncPeersDeltaLocked(oldPeers, newPeers []PeerRecord) error {
	newSet := make(map[string]PeerRecord, len(newPeers))
	for _, p := range newPeers {
		newSet[p.WGPublicKey] = p
	}
	var b strings.Builder
	for _, old := range oldPeers {
		if _, keep := newSet[old.WGPublicKey]; !keep {
			if pubHex, err := WGKeyToHex(old.WGPublicKey); err == nil {
				fmt.Fprintf(&b, "public_key=%s\nremove=true\n", pubHex)
			}
		}
	}
	for _, p := range newPeers {
		pubHex, err := WGKeyToHex(p.WGPublicKey)
		if err != nil {
			return err
		}
		pskHex, err := WGKeyToHex(p.WGPSK)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "public_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n", pubHex, pskHex, p.WGIP)
	}
	if b.Len() == 0 {
		return nil
	}
	return t.dev.IpcSet(b.String())
}

func (t *wgHostTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	_ = t.mainLn.Close()
	_ = t.pairLn.Close()
	t.dev.Close()
	return nil
}

type wgClientTransport struct {
	dev  *device.Device
	tnet *netstack.Net
	once sync.Once
}

func defaultClientTransportFactory(ctx context.Context, cfg ClientTransportConfig) (ClientTransport, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("no WireGuard endpoints supplied")
	}
	privHex, err := WGKeyToHex(cfg.ClientWGPrivateKey)
	if err != nil {
		return nil, err
	}
	hostPubHex, err := WGKeyToHex(cfg.HostWGPublicKey)
	if err != nil {
		return nil, err
	}
	pskHex, err := WGKeyToHex(cfg.PSK)
	if err != nil {
		return nil, err
	}
	clientAddr, err := netip.ParseAddr(cfg.ClientWGIP)
	if err != nil {
		return nil, fmt.Errorf("invalid client WG IP: %w", err)
	}
	hostIP := cfg.HostWGIP
	if hostIP == "" {
		hostIP = HostTunnelIP
	}

	// Resolve first valid UDP endpoint (preferring direct IPv4 endpoints).
	var resolvedEndpoint string
	for _, ep := range cfg.Endpoints {
		udpAddr, rerr := net.ResolveUDPAddr("udp4", ep)
		if rerr == nil && udpAddr != nil && udpAddr.IP != nil && udpAddr.Port > 0 {
			resolvedEndpoint = udpAddr.String()
			break
		}
	}
	if resolvedEndpoint == "" {
		return nil, errors.New("无法解析主机 WireGuard 地址")
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{clientAddr}, nil, wireguardMTU)
	if err != nil {
		return nil, fmt.Errorf("create client WireGuard netstack: %w", err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))

	// Strict /32 AllowedIP: NEVER 0.0.0.0/0, NEVER touches OS routing table.
	uapi := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
		privHex, hostPubHex, pskHex, resolvedEndpoint, hostIP,
	)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure client WireGuard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("start client WireGuard: %w", err)
	}
	if ctx.Err() != nil {
		dev.Close()
		return nil, ctx.Err()
	}
	return &wgClientTransport{dev: dev, tnet: tnet}, nil
}

func (c *wgClientTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dctx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	return c.tnet.DialContext(dctx, network, addr)
}

func (c *wgClientTransport) Close() error {
	c.once.Do(func() {
		c.dev.Close()
	})
	return nil
}
