// Package wirelink implements an unprivileged userspace WireGuard + mTLS 1.3
// transport, LAN/intranet host discovery, and one-time pairing for
// Claude-Cage Host-Client multi-machine workflows.
//
// It stays decoupled from VM, Lima, Mihomo, EgressGate, guestprofile, and
// account storage packages, and never mutates OS routing tables.
package wirelink

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	// KeySize is the byte length of WireGuard Curve25519 keys and PSKs.
	KeySize = 32
	// DefaultListenPort is the default UDP port for the userspace WireGuard host.
	DefaultListenPort = 51829
	// HostTunnelIP is the internal userspace netstack IP for the WireLink host.
	HostTunnelIP = "10.207.0.1"
	// HostTunnelPort is the internal TCP port inside the userspace WG tunnel for paired clients.
	HostTunnelPort = 17780
	// PairTunnelPort is the internal TCP port inside the temporary pairing WG tunnel.
	PairTunnelPort = 17781
	// MaxPairedPeers limits the number of paired companions per host.
	MaxPairedPeers = 8
)

// WGKeyPair holds a Curve25519 WireGuard static key pair encoded as standard Base64.
type WGKeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateWGKeyPair generates a fresh Curve25519 key pair using crypto/rand.
func GenerateWGKeyPair() (WGKeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return WGKeyPair{}, err
	}
	rawPriv := priv.Bytes()
	rawPub := priv.PublicKey().Bytes()
	out := WGKeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(rawPriv),
		PublicKey:  base64.StdEncoding.EncodeToString(rawPub),
	}
	clear(rawPriv)
	return out, nil
}

// WGPublicFromPrivate derives the Base64 Curve25519 public key from a Base64 private key.
func WGPublicFromPrivate(privB64 string) (string, error) {
	raw, err := DecodeWGKey(privB64)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("invalid WireGuard private key")
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// DecodeWGKey validates and decodes a 32-byte standard Base64 WireGuard key or PSK.
func DecodeWGKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != KeySize {
		return nil, errors.New("WireGuard key must be 32-byte standard Base64")
	}
	return raw, nil
}

// WGKeyToHex converts a Base64 32-byte WireGuard key into lowercase hex for UAPI IPC.
func WGKeyToHex(b64 string) (string, error) {
	raw, err := DecodeWGKey(b64)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return hex.EncodeToString(raw), nil
}

// GeneratePSK generates a fresh 32-byte random WireGuard pre-shared key (Base64).
func GeneratePSK() (string, error) {
	var raw [KeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	out := base64.StdEncoding.EncodeToString(raw[:])
	clear(raw[:])
	return out, nil
}

// GenerateEd25519Seed generates a fresh 32-byte Ed25519 seed (Base64).
func GenerateEd25519Seed() (string, error) {
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return "", err
	}
	out := base64.StdEncoding.EncodeToString(seed[:])
	clear(seed[:])
	return out, nil
}

// Ed25519FromSeed reconstructs an Ed25519 private key from a Base64 seed.
func Ed25519FromSeed(seedB64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seedB64))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("invalid Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(raw)
	clear(raw)
	return key, nil
}

// SPKIPinFromPublicKey computes the "sha256:<base64>" SPKI pin for an Ed25519 public key.
func SPKIPinFromPublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key")
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	return "sha256:" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// ValidateSPKIPin checks that pin is formatted as "sha256:<padded-base64-32-bytes>".
func ValidateSPKIPin(pin string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(pin, "sha256:")
	if !ok {
		return nil, errors.New("SPKI pin must start with sha256:")
	}
	digest, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(digest) != sha256.Size || base64.StdEncoding.EncodeToString(digest) != encoded {
		return nil, errors.New("SPKI pin must be sha256: followed by padded Base64 SHA-256 digest")
	}
	return digest, nil
}

// EqualSecret compares two strings in constant time.
func EqualSecret(a, b string) bool {
	return len(a) > 0 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// RandomHex returns n random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
