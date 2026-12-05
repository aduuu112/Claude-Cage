package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/host"
)

const deviceRoleFile = "device-role.json"

type deviceRoleRecord struct {
	Version   int    `json:"version"`
	Role      string `json:"role"`
	UpdatedAt string `json:"updated_at"`
}

// DeviceRoleStatus describes the local machine's selected role ("host" or "client").
type DeviceRoleStatus struct {
	Role            string `json:"role"`
	LockedClient    bool   `json:"locked_client_only"`
	HasLocalEnv     bool   `json:"has_local_env"`
	CanSwitchToHost bool   `json:"can_switch_to_host"`
}

func (s *Server) roleProfileDir() string {
	if s.desktopEntry {
		return filepath.Dir(s.profile)
	}
	return s.profile
}

func hasExistingLocalEnvironment(profileDir string) bool {
	for _, marker := range []string{"account.json", "state", "initialization.json"} {
		if _, err := os.Stat(filepath.Join(profileDir, marker)); err == nil {
			return true
		}
	}
	return false
}

func (s *Server) currentDeviceRole() DeviceRoleStatus {
	if s.clientOnly {
		return DeviceRoleStatus{
			Role:            "client",
			LockedClient:    true,
			HasLocalEnv:     false,
			CanSwitchToHost: false,
		}
	}
	dir := s.roleProfileDir()
	hasLocal := hasExistingLocalEnvironment(dir)
	path := filepath.Join(dir, deviceRoleFile)
	if err := host.CheckPrivateFile(path); err == nil {
		if data, rerr := os.ReadFile(path); rerr == nil {
			var rec deviceRoleRecord
			if json.Unmarshal(data, &rec) == nil && (rec.Role == "host" || rec.Role == "client") {
				return DeviceRoleStatus{
					Role:            rec.Role,
					LockedClient:    false,
					HasLocalEnv:     hasLocal,
					CanSwitchToHost: true,
				}
			}
		}
	}
	// Existing host users upgrading seamlessly default to "host" without disruption.
	if hasLocal {
		return DeviceRoleStatus{
			Role:            "host",
			LockedClient:    false,
			HasLocalEnv:     true,
			CanSwitchToHost: true,
		}
	}
	// If the user already paired a remote/wirelink host without creating a local env, default to "client".
	if s.remote != nil && s.remote.store != nil {
		if hosts, err := s.remote.store.List(); err == nil && len(hosts) > 0 {
			return DeviceRoleStatus{
				Role:            "client",
				LockedClient:    false,
				HasLocalEnv:     false,
				CanSwitchToHost: true,
			}
		}
	}
	// Fresh full-package installs default directly to "host" so single-machine
	// onboarding (and automated install verification) remains completely untouched.
	return DeviceRoleStatus{
		Role:            "host",
		LockedClient:    false,
		HasLocalEnv:     false,
		CanSwitchToHost: true,
	}
}

func (s *Server) saveDeviceRole(role string) (DeviceRoleStatus, error) {
	if s.clientOnly {
		return s.currentDeviceRole(), errors.New("当前为轻量副机客户端包，无法切换为本机主机；请安装完整版 Cage")
	}
	role = strings.TrimSpace(role)
	if role != "host" && role != "client" {
		return DeviceRoleStatus{}, errors.New("角色必须是 host 或 client")
	}
	dir := s.roleProfileDir()
	rec := deviceRoleRecord{
		Version:   1,
		Role:      role,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := writePrivate(filepath.Join(dir, deviceRoleFile), rec); err != nil {
		return DeviceRoleStatus{}, err
	}
	if !s.desktopEntry {
		if role == "client" {
			s.stopWireLinkHost()
		} else {
			s.restoreWireLinkHost()
		}
	}
	s.detachOnRoleSwitch(role)
	return s.currentDeviceRole(), nil
}

// detachOnRoleSwitch clears the active gateway selection when switching roles
// so reloading the UI lands immediately on the new role's entry view, even if
// the local host environment is absent or stopped.
func (s *Server) detachOnRoleSwitch(role string) {
	if s.remote == nil {
		return
	}
	if d := s.remote.desktop; d != nil {
		cur := d.context()
		if (role == "client" && cur.Mode == "local") || (role == "host" && cur.Mode == "remote") {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := d.disconnect(ctx, switchRequest{ConnectionID: cur.ConnectionID})
			cancel()
			if err != nil {
				// Fallback when local controller is unavailable or uninitialized.
				d.change.Lock()
				d.clearSelection()
				d.change.Unlock()
			}
		}
		return
	}
	if role == "host" && s.remote.isRemote() {
		snap := s.remote.manager.Snapshot()
		_ = s.remote.manager.Disconnect(snap.ConnectionID)
		s.remote.setRemote(false)
	}
}

func (s *Server) clientRoleRequest(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonReply(w, s.currentDeviceRole())
	case http.MethodPost:
		var input struct {
			Role string `json:"role"`
		}
		if !readJSON(w, r, &input, 4<<10) {
			return
		}
		status, err := s.saveDeviceRole(input.Role)
		if err != nil {
			requestError(w, err)
			return
		}
		jsonReply(w, status)
	default:
		http.NotFound(w, r)
	}
}
