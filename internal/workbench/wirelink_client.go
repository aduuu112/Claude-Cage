package workbench

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/remotehost"
	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
)

func (s *Server) clientWireLinkRequest(w http.ResponseWriter, r *http.Request, path string) {
	g := s.remote
	if g == nil {
		http.Error(w, "远程连接服务不可用", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodGet && path == "wirelink/discover":
		ctx, cancel := context.WithTimeout(r.Context(), 1600*time.Millisecond)
		defer cancel()
		hosts, err := wirelink.DiscoverHosts(ctx, 1500*time.Millisecond)
		if err != nil {
			requestError(w, err)
			return
		}
		if hosts == nil {
			hosts = []wirelink.DiscoveredHost{}
		}
		jsonReply(w, map[string]any{"hosts": hosts})

	case r.Method == http.MethodPost && path == "wirelink/pair":
		var input struct {
			PairCode         string `json:"pair_code"`
			EndpointOverride string `json:"endpoint_override,omitempty"`
			ClientName       string `json:"client_name,omitempty"`
		}
		if !readJSON(w, r, &input, 16<<10) {
			return
		}
		if strings.TrimSpace(input.PairCode) == "" {
			requestError(w, errors.New("请粘贴主机生成的配对码"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		profileDir := g.store.ProfileDir()
		paired, psk, err := wirelink.RedeemPairing(ctx, profileDir, input.PairCode, input.EndpointOverride, input.ClientName, nil)
		if err != nil {
			requestError(w, err)
			return
		}
		platform := paired.Platform
		if platform == "" {
			platform = "darwin"
		}
		// Reuse existing HostProfile ID if re-pairing with the same WireLink host.
		existingID := ""
		if list, lerr := g.store.List(); lerr == nil {
			for _, item := range list {
				if item.Transport == "wirelink" && item.WireLink != nil && item.WireLink.InstanceID == paired.InstanceID {
					existingID = item.ID
					break
				}
			}
		}
		saved, err := g.store.Upsert(remotehost.HostProfile{
			ID:        existingID,
			Name:      paired.HostName,
			Transport: "wirelink",
			Platform:  platform,
			WireLink: &remotehost.WireLinkProfile{
				InstanceID:   paired.InstanceID,
				HostWGPubKey: paired.HostWGPub,
				HostSPKIPin:  paired.HostSPKIPin,
				HostWGIP:     paired.HostWGIP,
				ClientWGIP:   paired.ClientWGIP,
				Endpoints:    paired.Endpoints,
			},
		})
		if err != nil {
			requestError(w, err)
			return
		}
		if err := wirelink.NewClientStore(profileDir).SavePSK(saved.ID, psk); err != nil {
			requestError(w, err)
			return
		}
		// Automatically initiate connection after successful pairing for zero-friction onboarding.
		state, connErr := s.connectWireLinkTarget(r.Context(), saved.ID)
		if connErr != nil {
			// Return saved profile along with connection state/error so UI can show clear status.
			if state.State == "" {
				state.State = "failed"
				state.Message = connErr.Error()
			}
		}
		jsonReply(w, map[string]any{
			"host":       saved,
			"connection": state,
		})

	case r.Method == http.MethodPost && path == "wirelink/quick-reconnect":
		var input struct {
			HostID string `json:"host_id,omitempty"`
		}
		_ = readJSON(w, r, &input, 4<<10)
		targetID := strings.TrimSpace(input.HostID)
		if targetID == "" {
			hosts, err := g.store.List()
			if err != nil {
				requestError(w, err)
				return
			}
			for i := len(hosts) - 1; i >= 0; i-- {
				if hosts[i].Transport == "wirelink" {
					targetID = hosts[i].ID
					break
				}
			}
		}
		if targetID == "" {
			http.Error(w, "尚未配对任何主机，请先使用配对码绑定", http.StatusNotFound)
			return
		}
		state, err := s.connectWireLinkTarget(r.Context(), targetID)
		if err != nil {
			requestError(w, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		jsonReply(w, state)

	default:
		http.NotFound(w, r)
	}
}

// connectWireLinkTarget connects to a paired WireLink host uniformly across
// both standalone client servers (g.desktop == nil) and full desktop gateways (g.desktop != nil).
func (s *Server) connectWireLinkTarget(ctx context.Context, hostID string) (remotehost.ConnectionState, error) {
	g := s.remote
	if g.desktop == nil {
		state, err := g.manager.Connect(hostID, remotehost.ConnectSecrets{})
		if err == nil {
			g.setRemote(true)
		}
		return state, err
	}
	d := g.desktop
	cur := d.context()
	if cur.Candidate != nil {
		_ = d.cancelCandidate(switchRequest{ConnectionID: cur.ConnectionID, CandidateID: cur.Candidate.ID})
		cur = d.context()
	}
	cand, err := d.prepare(switchRequest{
		ConnectionID: cur.ConnectionID,
		Mode:         "remote",
		HostID:       hostID,
	})
	if err != nil {
		return remotehost.ConnectionState{}, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		snap := d.context()
		if snap.Candidate == nil || snap.Candidate.ID != cand.ID {
			return snap.State, errors.New("连接候选已变更，请重试")
		}
		st := snap.Candidate.Connection
		switch st.State {
		case "connected":
			req := switchRequest{
				ConnectionID: snap.ConnectionID,
				CandidateID:  cand.ID,
				LocalAction:  "auto",
			}
			if cerr := d.commit(waitCtx, req); cerr != nil {
				// Preserve any running background local VM instead of failing the client connection.
				req.LocalAction = "keep"
				if cerr2 := d.commit(waitCtx, req); cerr2 != nil {
					_ = d.cancelCandidate(switchRequest{ConnectionID: snap.ConnectionID, CandidateID: cand.ID})
					return st, cerr2
				}
			}
			return d.context().State, nil
		case "failed":
			_ = d.cancelCandidate(switchRequest{ConnectionID: snap.ConnectionID, CandidateID: cand.ID})
			msg := st.Message
			if msg == "" {
				msg = "无法连接到主机，请确认主机已开启多机协同"
			}
			return st, errors.New(msg)
		}
		select {
		case <-waitCtx.Done():
			_ = d.cancelCandidate(switchRequest{ConnectionID: snap.ConnectionID, CandidateID: cand.ID})
			return st, errors.New("连接主机超时，请确认主机已开机且网络互通")
		case <-ticker.C:
		}
	}
}
