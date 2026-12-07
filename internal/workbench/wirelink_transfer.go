package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/Lee-xeo/Claude-Cage/internal/remotehost"
	"github.com/Lee-xeo/Claude-Cage/internal/wirelink"
	"github.com/google/uuid"
)

type transferJobRecord struct {
	progress wirelink.TransferProgress
	cancel   context.CancelFunc
}

type transferJobHub struct {
	mu          sync.Mutex
	jobs        map[string]*transferJobRecord
	order       []string
	subscribers map[chan wirelink.TransferProgress]struct{}
}

func newTransferJobHub() *transferJobHub {
	return &transferJobHub{
		jobs:        make(map[string]*transferJobRecord),
		subscribers: make(map[chan wirelink.TransferProgress]struct{}),
	}
}

func (h *transferJobHub) publish(p wirelink.TransferProgress) {
	h.mu.Lock()
	if rec, ok := h.jobs[p.JobID]; ok {
		rec.progress = p
	}
	for ch := range h.subscribers {
		select {
		case ch <- p:
		default:
		}
	}
	h.mu.Unlock()
}

func (h *transferJobHub) list() []wirelink.TransferProgress {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]wirelink.TransferProgress, 0, len(h.order))
	for i := len(h.order) - 1; i >= 0; i-- {
		if rec, ok := h.jobs[h.order[i]]; ok {
			out = append(out, rec.progress)
		}
	}
	return out
}

func (h *transferJobHub) subscribe() (chan wirelink.TransferProgress, func()) {
	ch := make(chan wirelink.TransferProgress, 32)
	h.mu.Lock()
	h.subscribers[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subscribers, ch)
		h.mu.Unlock()
	}
}

func (h *transferJobHub) cancel(id string) bool {
	h.mu.Lock()
	rec := h.jobs[id]
	h.mu.Unlock()
	if rec == nil || rec.cancel == nil {
		return false
	}
	rec.cancel()
	return true
}

// evictCompletedJobsLocked keeps the job history bounded without ever dropping
// an actively running job's cancel handle.
func evictCompletedJobsLocked(h *transferJobHub, limit int) {
	for len(h.order) > limit {
		evicted := false
		for i, id := range h.order {
			rec := h.jobs[id]
			if rec == nil || rec.progress.State != "running" {
				h.order = append(h.order[:i], h.order[i+1:]...)
				delete(h.jobs, id)
				evicted = true
				break
			}
		}
		if !evicted {
			// All tracked jobs are actively running; keep them until one finishes.
			return
		}
	}
}

func (s *Server) ensureTransferHub() *transferJobHub {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transferJobs == nil {
		s.transferJobs = newTransferJobHub()
	}
	return s.transferJobs
}

func (s *Server) localTransferRootStore() *wirelink.TransferRootStore {
	return wirelink.NewTransferRootStore(s.roleProfileDir())
}

func (s *Server) activeWireLinkSession(connID string) *remotehost.Session {
	g := s.remote
	if g == nil {
		return nil
	}
	if connID == "" {
		connID = g.context().ConnectionID
	}
	sess, err := g.clientShareSession(connID)
	if err != nil || sess == nil || sess.WireLinkHTTP == nil {
		return nil
	}
	return sess
}

func (s *Server) wireLinkHostTransfer(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalWorkloadForWireLink(w) {
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/api/wirelink/transfer/")
	s.serveTransferAPI(w, r, sub, true)
}

func (s *Server) clientTransferRequest(w http.ResponseWriter, r *http.Request, path string) {
	sub := strings.TrimPrefix(path, "transfer/")
	s.serveTransferAPI(w, r, sub, false)
}

type transferPeerInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	OS     string `json:"os,omitempty"`
	Role   string `json:"role"` // "host" | "client"
	Online bool   `json:"online"`
}

func (s *Server) resolveTransferPeer(r *http.Request, peerID string, hostMode bool) (*wirelink.FileClient, context.Context, error) {
	if !hostMode {
		sess := s.activeWireLinkSession(requestConnection(r))
		if sess == nil {
			return nil, nil, errors.New("请先通过多机协同（WireLink）连接主机")
		}
		return wirelink.NewFileClient(sess.WireLinkHTTP), sess.Context, nil
	}
	h := s.ensureWireLinkHost()
	if peerID == "" {
		st, err := h.Status()
		if err != nil {
			return nil, nil, err
		}
		for _, p := range st.Peers {
			if p.Online {
				peerID = p.ID
				break
			}
		}
		if peerID == "" && len(st.Peers) > 0 {
			peerID = st.Peers[0].ID
		}
	}
	if peerID == "" {
		return nil, nil, errors.New("暂无已配对副机，请先在「设置 → 多机协同」配对副机")
	}
	fc, _, err := h.PeerFileClient(peerID)
	if err != nil {
		return nil, nil, err
	}
	return fc, h.RunContext(), nil
}

func (s *Server) serveTransferAPI(w http.ResponseWriter, r *http.Request, sub string, hostMode bool) {
	localStore := s.localTransferRootStore()

	switch {
	case r.Method == http.MethodGet && sub == "peers":
		if !hostMode {
			sess := s.activeWireLinkSession(requestConnection(r))
			peers := []transferPeerInfo{}
			if sess != nil {
				ctx := s.remote.context()
				name := ctx.Name
				if name == "" {
					name = "Host"
				}
				peers = append(peers, transferPeerInfo{
					ID:     "host",
					Name:   name,
					OS:     ctx.ServerPlatform,
					Role:   "host",
					Online: true,
				})
			}
			jsonReply(w, map[string]any{"role": "client", "peers": peers})
			return
		}
		st, err := s.ensureWireLinkHost().Status()
		if err != nil {
			requestError(w, err)
			return
		}
		peers := make([]transferPeerInfo, 0, len(st.Peers))
		for _, p := range st.Peers {
			peers = append(peers, transferPeerInfo{
				ID:     p.ID,
				Name:   p.Name,
				OS:     p.OS,
				Role:   "client",
				Online: p.Online,
			})
		}
		jsonReply(w, map[string]any{"role": "host", "enabled": st.Enabled, "running": st.Running, "peers": peers})

	// ── Local authorized roots & directory browsing ──────────────────────────
	case r.Method == http.MethodGet && sub == "local/roots":
		roots, err := localStore.List()
		if err != nil {
			requestError(w, err)
			return
		}
		hostName, _ := os.Hostname()
		hostName = strings.TrimSuffix(strings.TrimSpace(hostName), ".local")
		jsonReply(w, map[string]any{
			"os":        runtime.GOOS,
			"host_name": hostName,
			"roots":     roots,
		})

	case r.Method == http.MethodPost && sub == "local/roots":
		var in struct {
			Path     string `json:"path"`
			Name     string `json:"name,omitempty"`
			Writable *bool  `json:"writable,omitempty"`
		}
		if !readJSON(w, r, &in, 16<<10) {
			return
		}
		writable := true
		if in.Writable != nil {
			writable = *in.Writable
		}
		root, err := localStore.Add(in.Path, in.Name, writable)
		if err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, root)

	case r.Method == http.MethodDelete && strings.HasPrefix(sub, "local/roots/"):
		id := strings.TrimPrefix(sub, "local/roots/")
		if err := localStore.Remove(id); err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})

	case r.Method == http.MethodGet && sub == "local/list":
		root, err := localStore.Get(r.URL.Query().Get("root"))
		if err != nil {
			requestError(w, err)
			return
		}
		entries, err := wirelink.ListEntriesInRoot(root, r.URL.Query().Get("path"))
		if err != nil {
			requestError(w, err)
			return
		}
		freeBytes, totalBytes := wirelink.DiskSpace(root.Path)
		jsonReply(w, map[string]any{
			"root":        root,
			"free_bytes":  freeBytes,
			"total_bytes": totalBytes,
			"entries":     entries,
		})

	// ── Remote peer roots & browsing over direct WireLink mTLS 1.3 ──────────
	case r.Method == http.MethodGet && sub == "remote/roots":
		fc, _, err := s.resolveTransferPeer(r, r.URL.Query().Get("peer"), hostMode)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		res, err := fc.ListRoots(r.Context())
		if err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, res)

	case r.Method == http.MethodGet && sub == "remote/list":
		fc, _, err := s.resolveTransferPeer(r, r.URL.Query().Get("peer"), hostMode)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		res, err := fc.ListDir(r.Context(), r.URL.Query().Get("root"), r.URL.Query().Get("path"))
		if err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, res)

	case r.Method == http.MethodPost && sub == "remote/mkdir":
		var in struct {
			PeerID string `json:"peer_id,omitempty"`
			Root   string `json:"root"`
			Path   string `json:"path"`
		}
		if !readJSON(w, r, &in, 16<<10) {
			return
		}
		fc, _, err := s.resolveTransferPeer(r, in.PeerID, hostMode)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err := fc.Mkdir(r.Context(), in.Root, in.Path); err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})

	// ── Transfer Jobs & SSE Progress ────────────────────────────────────────
	case r.Method == http.MethodGet && sub == "jobs":
		hub := s.ensureTransferHub()
		jsonReply(w, map[string]any{"jobs": hub.list()})

	case r.Method == http.MethodGet && sub == "jobs/events":
		hub := s.ensureTransferHub()
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		ch, unsub := hub.subscribe()
		defer unsub()
		// Emit initial snapshot
		if data, err := json.Marshal(map[string]any{"jobs": hub.list()}); err == nil {
			fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", data)
			flusher.Flush()
		}
		for {
			select {
			case <-r.Context().Done():
				return
			case prog := <-ch:
				if data, err := json.Marshal(prog); err == nil {
					fmt.Fprintf(w, "event: progress\ndata: %s\n\n", data)
					flusher.Flush()
				}
			}
		}

	case r.Method == http.MethodPost && sub == "jobs":
		var in wirelink.TransferJobRequest
		if !readJSON(w, r, &in, 64<<10) {
			return
		}
		fc, parentCtx, err := s.resolveTransferPeer(r, in.PeerID, hostMode)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		in.Mode = "copy" // Strictly verified copy only; never delete source files.
		if in.JobID == "" {
			in.JobID = uuid.NewString()
		}
		if len(in.SourcePaths) == 0 {
			requestError(w, errors.New("请先选择要传输的文件或文件夹"))
			return
		}
		hub := s.ensureTransferHub()
		jobCtx, cancel := context.WithCancel(parentCtx)
		initial := wirelink.TransferProgress{
			JobID:     in.JobID,
			State:     "running",
			Direction: in.Direction,
			Mode:      in.Mode,
		}
		hub.mu.Lock()
		hub.jobs[in.JobID] = &transferJobRecord{progress: initial, cancel: cancel}
		hub.order = append(hub.order, in.JobID)
		evictCompletedJobsLocked(hub, 20)
		hub.mu.Unlock()
		hub.publish(initial)

		go func() {
			defer cancel()
			_, _ = wirelink.RunTransferJob(jobCtx, localStore, fc, in, func(p wirelink.TransferProgress) {
				hub.publish(p)
			})
		}()
		w.WriteHeader(http.StatusAccepted)
		jsonReply(w, initial)

	case r.Method == http.MethodPost && strings.HasPrefix(sub, "jobs/") && strings.HasSuffix(sub, "/cancel"):
		id := strings.TrimSuffix(strings.TrimPrefix(sub, "jobs/"), "/cancel")
		hub := s.ensureTransferHub()
		if !hub.cancel(id) {
			http.NotFound(w, r)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})

	default:
		http.NotFound(w, r)
	}
}
