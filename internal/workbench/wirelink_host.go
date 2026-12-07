package workbench

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/Lee-xeo/Claude-Cage/internal/diagnostics"
	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
)

func (s *Server) ensureWireLinkHost() *wirelink.HostServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wirelinkHost != nil {
		return s.wirelinkHost
	}
	s.wirelinkHost = wirelink.NewHostServer(s.profile, wirelink.HostCallbacks{
		InstanceID: func() string { return s.instanceID },
		LoopbackPort: func() (int, error) {
			u, err := url.Parse(s.origin)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(u.Port())
		},
		Entry: func() (wirelink.EntryPayload, error) {
			re, err := ServerEntry(s.configPath)
			if err != nil {
				return wirelink.EntryPayload{}, err
			}
			return wirelink.EntryPayload{
				APIProtocol:  re.APIProtocol,
				InstanceID:   re.InstanceID,
				Version:      re.Version,
				Platform:     re.Platform,
				Runtime:      re.Runtime,
				Origin:       re.Origin,
				Ticket:       re.Ticket,
				RemoteView:   re.RemoteView,
				Capabilities: re.Capabilities,
			}, nil
		},
	})
	return s.wirelinkHost
}

func (s *Server) restoreWireLinkHost() {
	if s.clientOnly || s.desktopEntry {
		return
	}
	if s.currentDeviceRole().Role == "client" {
		return
	}
	if err := s.ensureWireLinkHost().StartIfEnabled(nil); err != nil {
		diagnostics.Log("warn", "wirelink", "恢复主机多机协同监听失败："+err.Error())
	}
}

func (s *Server) stopWireLinkHost() {
	s.mu.Lock()
	h := s.wirelinkHost
	s.mu.Unlock()
	if h != nil {
		h.Stop()
	}
}

func (s *Server) wireLinkRoutes(mux *discoverableMux) {
	mux.HandleFunc("GET /api/wirelink/host", s.wireLinkHostStatus)
	mux.HandleFunc("POST /api/wirelink/host/enable", s.wireLinkHostEnable)
	mux.HandleFunc("POST /api/wirelink/host/pair", s.wireLinkHostStartPair)
	mux.HandleFunc("DELETE /api/wirelink/host/pair", s.wireLinkHostCancelPair)
	mux.HandleFunc("DELETE /api/wirelink/host/peers/{id}", s.wireLinkHostRevokePeer)
	mux.HandleFunc("GET /api/wirelink/transfer/peers", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/local/roots", s.wireLinkHostTransfer)
	mux.HandleFunc("POST /api/wirelink/transfer/local/roots", s.wireLinkHostTransfer)
	mux.HandleFunc("DELETE /api/wirelink/transfer/local/roots/{id}", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/local/list", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/remote/roots", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/remote/list", s.wireLinkHostTransfer)
	mux.HandleFunc("POST /api/wirelink/transfer/remote/mkdir", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/jobs", s.wireLinkHostTransfer)
	mux.HandleFunc("GET /api/wirelink/transfer/jobs/events", s.wireLinkHostTransfer)
	mux.HandleFunc("POST /api/wirelink/transfer/jobs", s.wireLinkHostTransfer)
	mux.HandleFunc("POST /api/wirelink/transfer/jobs/{id}/cancel", s.wireLinkHostTransfer)
}

func (s *Server) requireLocalWorkloadForWireLink(w http.ResponseWriter) bool {
	if s.clientOnly || s.desktopEntry {
		http.Error(w, "请在本机主机环境中管理多机协同", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) wireLinkHostStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	st, err := s.ensureWireLinkHost().Status()
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, st)
}

func (s *Server) wireLinkHostEnable(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	var input struct {
		Enabled    bool `json:"enabled"`
		ListenPort int  `json:"listen_port,omitempty"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	st, err := s.ensureWireLinkHost().SetEnabled(input.Enabled, input.ListenPort, nil)
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, st)
}

func (s *Server) wireLinkHostStartPair(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	view, err := s.ensureWireLinkHost().StartPairing()
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, view)
}

func (s *Server) wireLinkHostCancelPair(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	s.ensureWireLinkHost().CancelPairing()
	jsonReply(w, map[string]bool{"ok": true})
}

func (s *Server) wireLinkHostRevokePeer(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		requestError(w, errors.New("缺少设备标识"))
		return
	}
	if err := s.ensureWireLinkHost().RevokePeer(id); err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, map[string]bool{"ok": true})
}
