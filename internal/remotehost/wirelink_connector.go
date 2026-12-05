package remotehost

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
)

// connectWireLink establishes a userspace WireGuard + mTLS 1.3 connection to a
// paired WireLink host, validates its ServerManifest and InstanceID, and returns a
// standard *Session compatible with remoteGateway, WebSockets, SSE, and cage-sftp-v1.
func connectWireLink(lifetime context.Context, profileDir string, p HostProfile, phase func(string)) (*Session, error) {
	p, err := normalizeProfile(p)
	if err != nil {
		return nil, err
	}
	if p.WireLink == nil {
		return nil, failure("invalid_profile", "缺少主机 WireLink 连接配置")
	}

	ready, cancelReady := context.WithTimeout(lifetime, 35*time.Second)
	defer cancelReady()

	endpoints := append([]string(nil), p.WireLink.Endpoints...)
	// Fast LAN discovery pass to pick up any changed host LAN IP automatically.
	phase("wirelink_discover")
	discCtx, discCancel := context.WithTimeout(ready, 1200*time.Millisecond)
	discovered, _ := wirelink.DiscoverHosts(discCtx, 1200*time.Millisecond)
	discCancel()
	for _, h := range discovered {
		if len(p.WireLink.InstanceID) >= len(h.InstancePrefix) &&
			p.WireLink.InstanceID[:len(h.InstancePrefix)] == h.InstancePrefix &&
			len(p.WireLink.HostSPKIPin) >= len(h.SPKIPrefix) &&
			p.WireLink.HostSPKIPin[:len(h.SPKIPrefix)] == h.SPKIPrefix {
			endpoints = append([]string{h.Endpoint}, endpoints...)
			break
		}
	}
	if len(endpoints) == 0 && p.Host != "" && p.Port > 0 {
		endpoints = []string{net.JoinHostPort(p.Host, strconv.Itoa(p.Port))}
	}

	phase("wirelink_tunnel")
	tunnel, err := wirelink.DialHost(
		ready,
		profileDir,
		p.ID,
		p.WireLink.HostWGPubKey,
		p.WireLink.HostSPKIPin,
		p.WireLink.HostWGIP,
		p.WireLink.ClientWGIP,
		endpoints,
		nil,
	)
	if err != nil {
		return nil, failure("wirelink_connect_failed", err.Error())
	}

	complete := false
	defer func() {
		if !complete {
			_ = tunnel.Close()
		}
	}()

	phase("server_handshake")
	manifest := ServerManifest{
		APIProtocol:  tunnel.Entry.APIProtocol,
		InstanceID:   tunnel.Entry.InstanceID,
		Version:      tunnel.Entry.Version,
		Platform:     tunnel.Entry.Platform,
		Runtime:      tunnel.Entry.Runtime,
		Capabilities: tunnel.Entry.Capabilities,
		Origin:       tunnel.Entry.Origin,
		Ticket:       tunnel.Entry.Ticket,
		RemoteView:   tunnel.Entry.RemoteView,
	}
	if err := ValidateManifest(manifest); err != nil {
		return nil, err
	}
	if manifest.InstanceID != p.WireLink.InstanceID {
		return nil, failure("instance_mismatch", "主机实例身份与配对记录不一致，已拒绝连接")
	}

	origin, _ := url.Parse(manifest.Origin)
	targetPort, _ := strconv.Atoi(origin.Port())

	life, cancelLife := context.WithCancel(lifetime)
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != origin.Host {
				return nil, failure("origin_refused", "拒绝访问主机声明之外的服务")
			}
			return tunnel.DialLoopbackContext(ctx, targetPort)
		},
	}
	jar, _ := cookiejar.New(nil)
	bound := &sessionTransport{base: transport, jar: jar, origin: manifest.Origin, ctx: life}
	var once sync.Once
	s := &Session{
		Manifest:     manifest.Public(),
		Transport:    bound,
		WireLinkHTTP: tunnel.HTTPClient(),
		Context:      life,
		Origin:       manifest.Origin,
	}
	s.close = func() error {
		once.Do(func() {
			cancelLife()
			transport.CloseIdleConnections()
			_ = tunnel.Close()
		})
		return nil
	}
	bound.invalidate = s.Close
	s.Client = &http.Client{
		Transport: bound,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return failure("redirect_refused", "主机服务重定向已拒绝")
		},
	}

	body, _ := json.Marshal(map[string]string{"token": manifest.Ticket})
	manifest.Ticket = ""
	req, _ := http.NewRequestWithContext(ready, http.MethodPost, s.Origin+"/api/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	response, err := s.Client.Do(req)
	clear(body)
	if err != nil {
		s.Close()
		return nil, failure("server_session_failed", "无法建立主机 Cage 会话")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	response.Body.Close()
	if response.StatusCode != http.StatusOK || len(jar.Cookies(origin)) == 0 {
		s.Close()
		return nil, failure("server_session_failed", "主机 Cage 未接受连接票据")
	}
	if ready.Err() != nil {
		s.Close()
		return nil, failure("connection_cancelled", "连接已取消")
	}
	complete = true
	context.AfterFunc(life, func() { _ = s.Close() })
	return s, nil
}
