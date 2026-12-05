package wirelink

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

const (
	// ALPNProtocol is the required TLS 1.3 application protocol for WireLink.
	ALPNProtocol = "cage-wirelink/1"

	certLifetime     = 24 * time.Hour
	certRenewHorizon = 2 * time.Hour
)

// TLSIdentity holds a persistent Ed25519 device key, its stable SPKI SHA-256
// pin, and an auto-rotating short-lived self-signed TLS 1.3 certificate so
// long-running hosts never present an expired certificate.
type TLSIdentity struct {
	priv ed25519.PrivateKey
	Pin  string

	mu          sync.Mutex
	Certificate tls.Certificate
	notAfter    time.Time
}

// NewTLSIdentityFromSeed creates an auto-rotating TLS 1.3 identity from a persistent Ed25519 seed.
func NewTLSIdentityFromSeed(seedB64 string) (*TLSIdentity, error) {
	priv, err := Ed25519FromSeed(seedB64)
	if err != nil {
		return nil, err
	}
	return NewTLSIdentityFromKey(priv)
}

// NewTLSIdentityFromKey creates an auto-rotating TLS 1.3 identity from an Ed25519 private key.
func NewTLSIdentityFromKey(priv ed25519.PrivateKey) (*TLSIdentity, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	keyCopy := append(ed25519.PrivateKey(nil), priv...)
	cert, pin, notAfter, err := signDeviceCertificate(keyCopy, time.Now())
	if err != nil {
		return nil, err
	}
	return &TLSIdentity{
		priv:        keyCopy,
		Pin:         pin,
		Certificate: cert,
		notAfter:    notAfter,
	}, nil
}

// CurrentCertificate returns a valid certificate, transparently re-signing with
// the same Ed25519 key (preserving the identical SPKI pin) when within 2 hours
// of expiration.
func (id *TLSIdentity) CurrentCertificate() (*tls.Certificate, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	now := time.Now()
	if id.Certificate.Leaf != nil && now.Add(certRenewHorizon).Before(id.notAfter) {
		cert := id.Certificate
		return &cert, nil
	}
	cert, _, notAfter, err := signDeviceCertificate(id.priv, now)
	if err != nil {
		return nil, err
	}
	id.Certificate = cert
	id.notAfter = notAfter
	out := id.Certificate
	return &out, nil
}

func signDeviceCertificate(priv ed25519.PrivateKey, now time.Time) (tls.Certificate, string, time.Time, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", time.Time{}, fmt.Errorf("generate certificate serial: %w", err)
	}
	notAfter := now.Add(certLifetime)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Cage WireLink Device"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"cage-wirelink.internal"},
	}
	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, "", time.Time{}, fmt.Errorf("create WireLink certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", time.Time{}, fmt.Errorf("parse WireLink certificate: %w", err)
	}
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return cert, "sha256:" + base64.StdEncoding.EncodeToString(digest[:]), notAfter, nil
}

// ClientTLSConfig builds a mutually authenticated TLS 1.3 client configuration
// pinned strictly to expectedHostPin.
func ClientTLSConfig(id *TLSIdentity, expectedHostPin string) (*tls.Config, error) {
	if id == nil {
		return nil, errors.New("client TLS identity required")
	}
	expectedDigest, err := ValidateSPKIPin(expectedHostPin)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{ALPNProtocol},
		ServerName:             "cage-wirelink.internal",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return id.CurrentCertificate()
		},
		InsecureSkipVerify: true, // Verified strictly via VerifyConnection SPKI pin + validity window below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyPeerState(cs, expectedDigest)
		},
	}, nil
}

// ServerTLSConfig builds a mutually authenticated TLS 1.3 server configuration
// that verifies every connecting client's SPKI pin against allowPin(pin).
func ServerTLSConfig(id *TLSIdentity, allowPin func(pin string) bool) (*tls.Config, error) {
	if id == nil {
		return nil, errors.New("server TLS identity required")
	}
	if allowPin == nil {
		return nil, errors.New("peer pin authorizer required")
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{ALPNProtocol},
		ClientAuth:             tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return id.CurrentCertificate()
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			pin, err := extractPeerPin(cs)
			if err != nil {
				return err
			}
			if !allowPin(pin) {
				return errors.New("client SPKI pin is not paired")
			}
			return nil
		},
	}, nil
}

// PairingServerTLSConfig builds a TLS 1.3 server config for the temporary 5-minute
// pairing channel (server cert is pinned by the client via the pairing code;
// client presents its own cert so the server can extract and verify its SPKI pin).
func PairingServerTLSConfig(id *TLSIdentity) (*tls.Config, error) {
	if id == nil {
		return nil, errors.New("server TLS identity required")
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{ALPNProtocol},
		ClientAuth:             tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return id.CurrentCertificate()
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := extractPeerPin(cs)
			return err
		},
	}, nil
}

func validatePeerLeaf(cs tls.ConnectionState) (*x509.Certificate, error) {
	if cs.Version != tls.VersionTLS13 {
		return nil, errors.New("TLS 1.3 required")
	}
	if cs.NegotiatedProtocol != ALPNProtocol {
		return nil, errors.New("unexpected ALPN protocol")
	}
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("peer certificate required")
	}
	leaf := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("peer identity certificate is outside its validity period")
	}
	return leaf, nil
}

func extractPeerPin(cs tls.ConnectionState) (string, error) {
	leaf, err := validatePeerLeaf(cs)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256:" + base64.StdEncoding.EncodeToString(digest[:]), nil
}

func verifyPeerState(cs tls.ConnectionState, expectedDigest []byte) error {
	leaf, err := validatePeerLeaf(cs)
	if err != nil {
		return err
	}
	got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(got[:], expectedDigest) != 1 {
		return errors.New("peer SPKI pin mismatch")
	}
	return nil
}
