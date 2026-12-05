package wirelink

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/host"
	"github.com/google/uuid"
)

const (
	hostConfigFile     = "wirelink-host.json"
	clientIdentityFile = "wirelink-identity.json"
	clientSecretsFile  = "wirelink-secrets.json"
	storeFormatVersion = 1
)

// PeerRecord represents one paired companion stored on the WireLink host.
type PeerRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OS          string `json:"os"`
	WGPublicKey string `json:"wg_public_key"`
	WGPSK       string `json:"wg_psk"`
	WGIP        string `json:"wg_ip"`
	SPKIPin     string `json:"spki_pin"`
	PairedAt    string `json:"paired_at"`
	LastSeenAt  string `json:"last_seen_at,omitempty"`
}

// PublicPeer is the redacted view of PeerRecord safe for UI/API responses.
type PublicPeer struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	OS         string `json:"os"`
	WGIP       string `json:"wg_ip"`
	SPKIPrefix string `json:"spki_prefix"`
	PairedAt   string `json:"paired_at"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	Online     bool   `json:"online"`
}

// Public converts a PeerRecord to a redacted PublicPeer.
func (p PeerRecord) Public(online bool) PublicPeer {
	prefix := p.SPKIPin
	if len(prefix) > 19 {
		prefix = prefix[:19]
	}
	return PublicPeer{
		ID:         p.ID,
		Name:       p.Name,
		OS:         p.OS,
		WGIP:       p.WGIP,
		SPKIPrefix: prefix,
		PairedAt:   p.PairedAt,
		LastSeenAt: p.LastSeenAt,
		Online:     online,
	}
}

// HostConfig is persisted in <profile>/wirelink-host.json with 0600 permissions.
type HostConfig struct {
	Version          int          `json:"version"`
	Enabled          bool         `json:"enabled"`
	ListenPort       int          `json:"listen_port"`
	HostWGPrivateKey string       `json:"host_wg_private_key"`
	HostEd25519Seed  string       `json:"host_ed25519_seed"`
	HostWGIP         string       `json:"host_wg_ip"`
	Peers            []PeerRecord `json:"peers"`
}

// ClientIdentity is persisted in <client-profile>/wirelink-identity.json (0600).
type ClientIdentity struct {
	Version            int    `json:"version"`
	ClientWGPrivateKey string `json:"client_wg_private_key"`
	ClientEd25519Seed  string `json:"client_ed25519_seed"`
}

// ClientSecret stores per-host WireGuard PSK outside remote-hosts.json.
type ClientSecret struct {
	HostID string `json:"host_id"`
	WGPSK  string `json:"wg_psk"`
}

type clientSecretsFilePayload struct {
	Version int            `json:"version"`
	Secrets []ClientSecret `json:"secrets"`
}

var fileLocks sync.Map

func lockFor(dir string) *sync.Mutex {
	abs, err := filepath.Abs(dir)
	if err == nil {
		dir = abs
	}
	v, _ := fileLocks.LoadOrStore(filepath.Clean(dir), &sync.Mutex{})
	return v.(*sync.Mutex)
}

func writePrivateJSON(dir, name string, value any) error {
	if err := host.EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("create private dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err = host.ProtectFile(tmpPath); err == nil {
		enc := json.NewEncoder(tmp)
		enc.SetIndent("", "  ")
		err = enc.Encode(value)
	}
	if err == nil {
		err = tmp.Sync()
	}
	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmpPath, filepath.Join(dir, name))
	}
	return err
}

func readPrivateJSON(dir, name string, out any) (bool, error) {
	path := filepath.Join(dir, name)
	if err := host.CheckPrivateFile(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return false, fmt.Errorf("invalid %s: %w", name, err)
	}
	return true, nil
}

// HostStore manages <profile>/wirelink-host.json safely across goroutines.
type HostStore struct {
	dir string
	mu  *sync.Mutex
}

func NewHostStore(profileDir string) *HostStore {
	return &HostStore{dir: profileDir, mu: lockFor(profileDir + ":host")}
}

// LoadOrInit loads wirelink-host.json or initializes fresh keys if absent.
func (s *HostStore) LoadOrInit() (HostConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadOrInitLocked()
}

func (s *HostStore) loadOrInitLocked() (HostConfig, error) {
	var cfg HostConfig
	ok, err := readPrivateJSON(s.dir, hostConfigFile, &cfg)
	if err != nil {
		return HostConfig{}, err
	}
	if ok {
		if cfg.Version != storeFormatVersion {
			return HostConfig{}, errors.New("unsupported wirelink-host.json version")
		}
		if cfg.ListenPort == 0 {
			cfg.ListenPort = DefaultListenPort
		}
		if cfg.HostWGIP == "" {
			cfg.HostWGIP = HostTunnelIP
		}
		if cfg.Peers == nil {
			cfg.Peers = []PeerRecord{}
		}
		return cfg, nil
	}
	wgKeys, err := GenerateWGKeyPair()
	if err != nil {
		return HostConfig{}, err
	}
	edSeed, err := GenerateEd25519Seed()
	if err != nil {
		return HostConfig{}, err
	}
	cfg = HostConfig{
		Version:          storeFormatVersion,
		Enabled:          false,
		ListenPort:       DefaultListenPort,
		HostWGPrivateKey: wgKeys.PrivateKey,
		HostEd25519Seed:  edSeed,
		HostWGIP:         HostTunnelIP,
		Peers:            []PeerRecord{},
	}
	if err := writePrivateJSON(s.dir, hostConfigFile, cfg); err != nil {
		return HostConfig{}, err
	}
	return cfg, nil
}

// SetEnabled updates the enabled flag and optional listen port.
func (s *HostStore) SetEnabled(enabled bool, listenPort int) (HostConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadOrInitLocked()
	if err != nil {
		return HostConfig{}, err
	}
	cfg.Enabled = enabled
	if listenPort > 1024 && listenPort <= 65535 {
		cfg.ListenPort = listenPort
	}
	if err := writePrivateJSON(s.dir, hostConfigFile, cfg); err != nil {
		return HostConfig{}, err
	}
	return cfg, nil
}

// AllocateClientIP picks the next unused 10.207.0.X address (2..250).
func AllocateClientIP(peers []PeerRecord) (string, error) {
	used := make(map[string]bool, len(peers))
	for _, p := range peers {
		used[p.WGIP] = true
	}
	for i := 2; i <= 250; i++ {
		candidate := fmt.Sprintf("10.207.0.%d", i)
		if !used[candidate] {
			return candidate, nil
		}
	}
	return "", errors.New("no available WireLink client IP addresses")
}

// AddPeer persists a newly paired companion. If the same SPKI pin already exists,
// it updates that peer record in place instead of consuming an extra slot.
func (s *HostStore) AddPeer(name, clientOS, wgPub, wgPSK, wgIP, spkiPin string) (PeerRecord, HostConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadOrInitLocked()
	if err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	if _, err := DecodeWGKey(wgPub); err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	if _, err := DecodeWGKey(wgPSK); err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	if _, err := ValidateSPKIPin(spkiPin); err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	name = truncateRunes(strings.TrimSpace(name), 120)
	if name == "" {
		name = "协同副机"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for i, existing := range cfg.Peers {
		if existing.SPKIPin == spkiPin || existing.WGPublicKey == wgPub {
			cfg.Peers[i].Name = name
			cfg.Peers[i].OS = clientOS
			cfg.Peers[i].WGPublicKey = wgPub
			cfg.Peers[i].WGPSK = wgPSK
			if wgIP != "" {
				cfg.Peers[i].WGIP = wgIP
			}
			cfg.Peers[i].SPKIPin = spkiPin
			cfg.Peers[i].PairedAt = now
			if err := writePrivateJSON(s.dir, hostConfigFile, cfg); err != nil {
				return PeerRecord{}, HostConfig{}, err
			}
			return cfg.Peers[i], cfg, nil
		}
	}
	if len(cfg.Peers) >= MaxPairedPeers {
		return PeerRecord{}, HostConfig{}, fmt.Errorf("已配对设备已达上限（%d 台），请先撤销不再使用的设备", MaxPairedPeers)
	}
	if wgIP == "" {
		wgIP, err = AllocateClientIP(cfg.Peers)
		if err != nil {
			return PeerRecord{}, HostConfig{}, err
		}
	}
	rec := PeerRecord{
		ID:          uuid.NewString(),
		Name:        name,
		OS:          clientOS,
		WGPublicKey: wgPub,
		WGPSK:       wgPSK,
		WGIP:        wgIP,
		SPKIPin:     spkiPin,
		PairedAt:    now,
	}
	cfg.Peers = append(cfg.Peers, rec)
	if err := writePrivateJSON(s.dir, hostConfigFile, cfg); err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	return rec, cfg, nil
}

// RemovePeer deletes a paired client by ID and returns the removed record.
func (s *HostStore) RemovePeer(id string) (PeerRecord, HostConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadOrInitLocked()
	if err != nil {
		return PeerRecord{}, HostConfig{}, err
	}
	for i, p := range cfg.Peers {
		if p.ID == id {
			cfg.Peers = append(cfg.Peers[:i], cfg.Peers[i+1:]...)
			if err := writePrivateJSON(s.dir, hostConfigFile, cfg); err != nil {
				return PeerRecord{}, HostConfig{}, err
			}
			return p, cfg, nil
		}
	}
	return PeerRecord{}, HostConfig{}, errors.New("未找到该已配对设备")
}

// TouchPeer updates LastSeenAt for a peer identified by SPKI pin.
func (s *HostStore) TouchPeer(spkiPin string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadOrInitLocked()
	if err != nil {
		return
	}
	for i, p := range cfg.Peers {
		if p.SPKIPin == spkiPin {
			cfg.Peers[i].LastSeenAt = time.Now().UTC().Format(time.RFC3339)
			_ = writePrivateJSON(s.dir, hostConfigFile, cfg)
			return
		}
	}
}

// ClientStore manages client identity & per-host PSKs in the client profile directory.
type ClientStore struct {
	dir string
	mu  *sync.Mutex
}

func NewClientStore(profileDir string) *ClientStore {
	return &ClientStore{dir: profileDir, mu: lockFor(profileDir + ":client")}
}

// LoadOrInitIdentity returns the client's persistent WireGuard + Ed25519 keys.
func (s *ClientStore) LoadOrInitIdentity() (ClientIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var id ClientIdentity
	ok, err := readPrivateJSON(s.dir, clientIdentityFile, &id)
	if err != nil {
		return ClientIdentity{}, err
	}
	if ok {
		if id.Version != storeFormatVersion {
			return ClientIdentity{}, errors.New("unsupported wirelink-identity.json version")
		}
		return id, nil
	}
	wgKeys, err := GenerateWGKeyPair()
	if err != nil {
		return ClientIdentity{}, err
	}
	edSeed, err := GenerateEd25519Seed()
	if err != nil {
		return ClientIdentity{}, err
	}
	id = ClientIdentity{
		Version:            storeFormatVersion,
		ClientWGPrivateKey: wgKeys.PrivateKey,
		ClientEd25519Seed:  edSeed,
	}
	if err := writePrivateJSON(s.dir, clientIdentityFile, id); err != nil {
		return ClientIdentity{}, err
	}
	return id, nil
}

// SavePSK stores or updates the WireGuard PSK for a given hostID.
func (s *ClientStore) SavePSK(hostID, psk string) error {
	if strings.TrimSpace(hostID) == "" {
		return errors.New("hostID required")
	}
	if _, err := DecodeWGKey(psk); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var data clientSecretsFilePayload
	_, err := readPrivateJSON(s.dir, clientSecretsFile, &data)
	if err != nil {
		return err
	}
	data.Version = storeFormatVersion
	updated := false
	for i, item := range data.Secrets {
		if item.HostID == hostID {
			data.Secrets[i].WGPSK = psk
			updated = true
			break
		}
	}
	if !updated {
		data.Secrets = append(data.Secrets, ClientSecret{HostID: hostID, WGPSK: psk})
	}
	return writePrivateJSON(s.dir, clientSecretsFile, data)
}

// LoadPSK retrieves the WireGuard PSK for a given hostID.
func (s *ClientStore) LoadPSK(hostID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data clientSecretsFilePayload
	ok, err := readPrivateJSON(s.dir, clientSecretsFile, &data)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("未找到主机加密密钥，请重新配对")
	}
	for _, item := range data.Secrets {
		if item.HostID == hostID {
			return item.WGPSK, nil
		}
	}
	return "", errors.New("未找到主机加密密钥，请重新配对")
}

// DeletePSK removes the WireGuard PSK for a given hostID.
func (s *ClientStore) DeletePSK(hostID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data clientSecretsFilePayload
	ok, err := readPrivateJSON(s.dir, clientSecretsFile, &data)
	if err != nil || !ok {
		return err
	}
	filtered := data.Secrets[:0]
	for _, item := range data.Secrets {
		if item.HostID != hostID {
			filtered = append(filtered, item)
		}
	}
	data.Secrets = filtered
	return writePrivateJSON(s.dir, clientSecretsFile, data)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
