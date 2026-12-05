package wirelink

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DiscoveryMulticastAddr is the LAN-local (TTL=1) IPv4 multicast group for host discovery.
	DiscoveryMulticastAddr = "239.255.77.88:51830"
	// DiscoveryPort is the UDP port used for LAN host discovery.
	DiscoveryPort = 51830
)

// DiscoveryQuery is broadcast by companions on LAN to find WireLink hosts.
type DiscoveryQuery struct {
	Op      string `json:"op"`
	Version int    `json:"v"`
	Nonce   string `json:"nonce"`
}

// DiscoveryAnnouncement is the ONLY public metadata broadcast by a WireLink host.
// It NEVER contains keys, PSKs, pairing secrets, tickets, proxy info, or paths.
type DiscoveryAnnouncement struct {
	Op             string `json:"op"`
	Version        int    `json:"v"`
	Nonce          string `json:"nonce"`
	Name           string `json:"name"`
	InstancePrefix string `json:"instance_prefix"`
	SPKIPrefix     string `json:"spki_prefix"`
	WGPort         int    `json:"wg_port"`
	PairingOpen    bool   `json:"pairing_open"`
	Timestamp      int64  `json:"ts"`
}

// DiscoveredHost is returned to the client UI after LAN discovery.
type DiscoveredHost struct {
	Name           string `json:"name"`
	InstancePrefix string `json:"instance_prefix"`
	SPKIPrefix     string `json:"spki_prefix"`
	IP             string `json:"ip"`
	WGPort         int    `json:"wg_port"`
	Endpoint       string `json:"endpoint"`
	PairingOpen    bool   `json:"pairing_open"`
}

// LocalEndpointHints enumerates non-loopback, non-link-local IPv4 endpoints on
// this machine (preserving LAN Wi-Fi/Ethernet and existing external WireGuard
// interfaces) formatted as "<ip>:<port>".
func LocalEndpointHints(port int) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	type scored struct {
		ep    string
		score int
	}
	var out []scored
	seen := map[string]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		// Skip container/VM virtual bridges so clients don't waste probes on unreachable internal bridges.
		if strings.HasPrefix(lower, "docker") || strings.HasPrefix(lower, "br-") || strings.HasPrefix(lower, "veth") || strings.HasPrefix(lower, "bridge") || strings.HasPrefix(lower, "awdl") || strings.HasPrefix(lower, "llw") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
				continue
			}
			ep := net.JoinHostPort(ip4.String(), strconv.Itoa(port))
			if seen[ep] {
				continue
			}
			seen[ep] = true
			// Prioritize typical LAN RFC1918 (192.168/172.16/10.) first.
			sc := 2
			if ip4[0] == 192 && ip4[1] == 168 {
				sc = 0
			} else if ip4[0] == 10 || (ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) {
				sc = 1
			}
			out = append(out, scored{ep: ep, score: sc})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score < out[j].score
		}
		return out[i].ep < out[j].ep
	})
	res := make([]string, 0, len(out))
	for _, item := range out {
		res = append(res, item.ep)
	}
	return res
}

// DiscoveryResponder listens for LAN discovery queries and replies with public
// host metadata while enabled.
type DiscoveryResponder struct {
	conn *net.UDPConn
	done chan struct{}
}

// StartDiscoveryResponder starts listening on UDP :51830 (multicast + broadcast).
// It silently ignores malformed packets and stops cleanly when ctx is canceled.
func StartDiscoveryResponder(ctx context.Context, provider func() (DiscoveryAnnouncement, bool)) (*DiscoveryResponder, error) {
	addr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", DiscoveryPort))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		// Non-fatal fallback: try multicast listener if port bind failed.
		maddr, merr := net.ResolveUDPAddr("udp4", DiscoveryMulticastAddr)
		if merr != nil {
			return nil, err
		}
		conn, err = net.ListenMulticastUDP("udp4", nil, maddr)
		if err != nil {
			return nil, err
		}
	}
	r := &DiscoveryResponder{conn: conn, done: make(chan struct{})}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	go func() {
		defer close(r.done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var q DiscoveryQuery
			if json.Unmarshal(buf[:n], &q) != nil || q.Op != "discover" || q.Version != 1 || len(q.Nonce) < 8 || len(q.Nonce) > 64 {
				continue
			}
			ann, ok := provider()
			if !ok {
				continue
			}
			ann.Op = "announce"
			ann.Version = 1
			ann.Nonce = q.Nonce
			ann.Timestamp = time.Now().Unix()
			reply, err := json.Marshal(ann)
			if err != nil {
				continue
			}
			_, _ = conn.WriteToUDP(reply, peer)
		}
	}()
	return r, nil
}

// Close stops the discovery responder and waits for its goroutine to exit.
func (r *DiscoveryResponder) Close() {
	if r == nil {
		return
	}
	_ = r.conn.Close()
	<-r.done
}

// DiscoverHosts sends LAN UDP discovery queries (broadcast + multicast) and
// collects unique host announcements until timeout or ctx cancellation.
func DiscoverHosts(ctx context.Context, timeout time.Duration) ([]DiscoveredHost, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	nonce, err := RandomHex(8)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(DiscoveryQuery{Op: "discover", Version: 1, Nonce: nonce})
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)

	targets := discoveryTargets()
	sendOnce := func() {
		for _, target := range targets {
			_, _ = conn.WriteToUDP(payload, target)
		}
	}
	sendOnce()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(450 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				sendOnce()
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-stop:
				return
			}
		}
	}()

	found := map[string]DiscoveredHost{}
	buf := make([]byte, 2048)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		var ann DiscoveryAnnouncement
		if json.Unmarshal(buf[:n], &ann) != nil || ann.Op != "announce" || ann.Version != 1 || ann.Nonce != nonce {
			continue
		}
		if ann.WGPort < 1 || ann.WGPort > 65535 || ann.InstancePrefix == "" || ann.SPKIPrefix == "" {
			continue
		}
		ip := peer.IP.String()
		key := ann.InstancePrefix + "|" + ip
		found[key] = DiscoveredHost{
			Name:           ann.Name,
			InstancePrefix: ann.InstancePrefix,
			SPKIPrefix:     ann.SPKIPrefix,
			IP:             ip,
			WGPort:         ann.WGPort,
			Endpoint:       net.JoinHostPort(ip, strconv.Itoa(ann.WGPort)),
			PairingOpen:    ann.PairingOpen,
		}
	}
	res := make([]DiscoveredHost, 0, len(found))
	for _, h := range found {
		res = append(res, h)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}

func discoveryTargets() []*net.UDPAddr {
	var targets []*net.UDPAddr
	if m, err := net.ResolveUDPAddr("udp4", DiscoveryMulticastAddr); err == nil {
		targets = append(targets, m)
	}
	if b, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("255.255.255.255:%d", DiscoveryPort)); err == nil {
		targets = append(targets, b)
	}
	// Also include loopback for single-machine testing / local discovery.
	if l, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", DiscoveryPort)); err == nil {
		targets = append(targets, l)
	}
	return targets
}
