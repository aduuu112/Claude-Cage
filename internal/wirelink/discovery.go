package wirelink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/ipv4"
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
		if isIgnoredLANInterface(iface) {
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

// isIgnoredLANInterface filters out loopback and virtual bridge interfaces
// so LAN discovery and endpoint hints target real Wi-Fi/Ethernet/VPN adapters.
func isIgnoredLANInterface(iface net.Interface) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return true
	}
	lower := strings.ToLower(iface.Name)
	return strings.HasPrefix(lower, "docker") ||
		strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "veth") ||
		strings.HasPrefix(lower, "bridge") ||
		strings.HasPrefix(lower, "awdl") ||
		strings.HasPrefix(lower, "llw")
}

// subnetBroadcastIP computes the IPv4 directed broadcast address (ip | ^mask)
// for a LAN subnet, returning nil for /31, /32, or non-IPv4 networks.
func subnetBroadcastIP(ipNet *net.IPNet) net.IP {
	if ipNet == nil {
		return nil
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return nil
	}
	mask := ipNet.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if len(mask) != net.IPv4len {
		return nil
	}
	ones, bits := net.IPMask(mask).Size()
	if bits != 32 || ones <= 0 || ones >= 31 {
		return nil
	}
	bcast := make(net.IP, net.IPv4len)
	for i := 0; i < net.IPv4len; i++ {
		bcast[i] = ip4[i] | ^mask[i]
	}
	return bcast
}

func activeLANInterfaces() []net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.Interface
	for _, iface := range ifaces {
		if isIgnoredLANInterface(iface) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hasV4 := false
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() && !ip4.IsMulticast() {
				hasV4 = true
				break
			}
		}
		if hasV4 {
			out = append(out, iface)
		}
	}
	return out
}

// StartDiscoveryResponder starts listening on UDP :51830 (multicast + broadcast).
// It silently ignores malformed packets and stops cleanly when ctx is canceled.
func StartDiscoveryResponder(ctx context.Context, provider func() (DiscoveryAnnouncement, bool)) (*DiscoveryResponder, error) {
	addr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", DiscoveryPort))
	if err != nil {
		return nil, err
	}
	maddr, merr := net.ResolveUDPAddr("udp4", DiscoveryMulticastAddr)
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		// Non-fatal fallback: try multicast listener if port bind failed.
		if merr != nil {
			return nil, err
		}
		conn, err = net.ListenMulticastUDP("udp4", nil, maddr)
		if err != nil {
			return nil, err
		}
	} else if merr == nil {
		// Join the LAN multicast group on every active IPv4 interface so multicast
		// probes from Windows/macOS/Linux companions are accepted alongside broadcasts.
		pc := ipv4.NewPacketConn(conn)
		joined := false
		for _, iface := range activeLANInterfaces() {
			if iface.Flags&net.FlagMulticast == 0 {
				continue
			}
			ifaceCopy := iface
			if jerr := pc.JoinGroup(&ifaceCopy, maddr); jerr == nil {
				joined = true
			}
		}
		if !joined {
			_ = pc.JoinGroup(nil, maddr)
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
	maddr, _ := net.ResolveUDPAddr("udp4", DiscoveryMulticastAddr)
	mcastIfaces := activeLANInterfaces()
	pc := ipv4.NewPacketConn(conn)
	_ = pc.SetMulticastTTL(1)

	sendOnce := func() {
		for _, target := range targets {
			_, _ = conn.WriteToUDP(payload, target)
		}
		if maddr != nil {
			sentMcast := false
			for _, iface := range mcastIfaces {
				if iface.Flags&net.FlagMulticast == 0 {
					continue
				}
				ifaceCopy := iface
				if err := pc.SetMulticastInterface(&ifaceCopy); err == nil {
					if _, err := conn.WriteToUDP(payload, maddr); err == nil {
						sentMcast = true
					}
				}
			}
			if !sentMcast {
				_, _ = conn.WriteToUDP(payload, maddr)
			}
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
	transientErrs := 0
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				break
			}
			transientErrs++
			if transientErrs > 8 {
				break
			}
			continue
		}
		transientErrs = 0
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
	seen := map[string]bool{}
	add := func(host string) {
		addrStr := net.JoinHostPort(host, strconv.Itoa(DiscoveryPort))
		if seen[addrStr] {
			return
		}
		if resolved, err := net.ResolveUDPAddr("udp4", addrStr); err == nil {
			seen[addrStr] = true
			targets = append(targets, resolved)
		}
	}
	// Subnet directed broadcast for every active LAN IPv4 adapter (reliable across
	// multi-homed Windows/macOS machines with WSL/Hyper-V/VPN virtual adapters).
	for _, iface := range activeLANInterfaces() {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if bcast := subnetBroadcastIP(ipNet); bcast != nil {
				add(bcast.String())
			}
		}
	}
	add("255.255.255.255")
	// Also include loopback for single-machine testing / local discovery.
	add("127.0.0.1")
	return targets
}
