package crypto

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	ALPNTelepat = "telepat/1"

	DomainEK        = "telepat-ek-v1"
	DomainAuth      = "telepat-auth-v1"
	DomainPresence  = "telepat-presence-v1"
	DomainSignal    = "telepat-signal-v1"
	DomainTelemetry = "telepat-telemetry-v1"
	DomainThanks    = "telepat-thanks-v1"

	SignalEncInfo = "telepat-signal-enc-v1"
	PunchKeyInfo  = "telepat-punch-v1"
)

// Identity holds a peer's Ed25519 long-term identity key and signed X25519 signaling key.
type Identity struct {
	IKPriv       ed25519.PrivateKey
	IKPub        ed25519.PublicKey
	EKPriv       []byte // 32B X25519
	EKPub        []byte // 32B X25519
	EKValidUntil int64
	EKSig        []byte // 64B Ed25519
	PeerID       string // 64 lowercase hex chars
}

// TrustedPeer defines local Zero-Trust authorization for a friend in the Trust Store.
type TrustedPeer struct {
	PeerID             string            `json:"peer_id"`
	IKPub              ed25519.PublicKey `json:"-"`
	IKPubB64           string            `json:"ik_pub"`
	EKPub              []byte            `json:"-"`
	EKPubB64           string            `json:"ek_pub"`
	EKValidUntil       int64             `json:"ek_valid_until"`
	EKSigB64           string            `json:"ek_sig"`
	Name               string            `json:"name"`
	CanUseAsExit       bool              `json:"can_use_as_exit"`
	CanConnectAsClient bool              `json:"can_connect_as_client"`
	MaxStreams         int               `json:"max_streams"`
	MaxRateMbps        int               `json:"max_rate_mbps"`
	DailyQuotaMB       int64             `json:"daily_quota_mb"`
	Revoked            bool              `json:"revoked"`
}

// TrustStore manages locally verified peers for mTLS 1.3 and E2E signaling.
type TrustStore struct {
	mu         sync.RWMutex
	peers      map[string]*TrustedPeer
	revokedIDs map[string]struct{}
}

func NewTrustStore() *TrustStore {
	return &TrustStore{
		peers:      make(map[string]*TrustedPeer),
		revokedIDs: make(map[string]struct{}),
	}
}

func (ts *TrustStore) Upsert(p TrustedPeer) error {
	if len(p.IKPub) == 0 && p.IKPubB64 != "" {
		b, err := DecodeB64Exact(p.IKPubB64, ed25519.PublicKeySize)
		if err != nil {
			return fmt.Errorf("invalid ik_pub: %w", err)
		}
		p.IKPub = ed25519.PublicKey(b)
	}
	if len(p.IKPub) != ed25519.PublicKeySize {
		return errors.New("missing 32B ik_pub")
	}
	if len(p.EKPub) == 0 && p.EKPubB64 != "" {
		b, err := DecodeB64Exact(p.EKPubB64, 32)
		if err != nil {
			return fmt.Errorf("invalid ek_pub: %w", err)
		}
		p.EKPub = b
	}
	p.PeerID = PeerIDFromIK(p.IKPub)
	p.IKPubB64 = EncodeB64(p.IKPub)
	if len(p.EKPub) == 32 {
		p.EKPubB64 = EncodeB64(p.EKPub)
	}
	if p.MaxStreams <= 0 {
		p.MaxStreams = 256
	}

	cp := p
	ts.mu.Lock()
	ts.peers[p.PeerID] = &cp
	if p.Revoked {
		ts.revokedIDs[p.PeerID] = struct{}{}
	} else {
		delete(ts.revokedIDs, p.PeerID)
	}
	ts.mu.Unlock()
	return nil
}

func (ts *TrustStore) Get(peerID string) (TrustedPeer, bool) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	p, ok := ts.peers[peerID]
	if !ok {
		return TrustedPeer{}, false
	}
	return *p, true
}

func (ts *TrustStore) Revoke(peerID string) {
	if peerID == "" {
		return
	}
	ts.mu.Lock()
	ts.revokedIDs[peerID] = struct{}{}
	if p, ok := ts.peers[peerID]; ok {
		p.Revoked = true
	}
	ts.mu.Unlock()
}

// IsRevoked reports whether peerID has been locally revoked (even if no full
// TrustedPeer record is loaded, e.g. after app restart from persisted denylist).
func (ts *TrustStore) IsRevoked(peerID string) bool {
	if peerID == "" {
		return false
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	if _, ok := ts.revokedIDs[peerID]; ok {
		return true
	}
	if p, ok := ts.peers[peerID]; ok && p.Revoked {
		return true
	}
	return false
}

func (ts *TrustStore) List() []TrustedPeer {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	out := make([]TrustedPeer, 0, len(ts.peers))
	for _, p := range ts.peers {
		out = append(out, *p)
	}
	return out
}

func EncodeB64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func DecodeB64Var(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func DecodeB64Exact(s string, expectedLen int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != expectedLen {
		return nil, fmt.Errorf("length mismatch: got %d want %d", len(b), expectedLen)
	}
	return b, nil
}

func PeerIDFromIK(ikPub ed25519.PublicKey) string {
	sum := sha256.Sum256(ikPub)
	return hex.EncodeToString(sum[:])
}

func GenerateIdentity(nowSec int64) (*Identity, error) {
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	ikPub, ikPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ekPriv := make([]byte, 32)
	if _, err := rand.Read(ekPriv); err != nil {
		return nil, err
	}
	ekPub, err := curve25519.X25519(ekPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	validUntil := nowSec + 365*86400
	ekSig := ed25519.Sign(ikPriv, EKSigningPayload(ekPub, validUntil))
	return &Identity{
		IKPriv:       ikPriv,
		IKPub:        ikPub,
		EKPriv:       ekPriv,
		EKPub:        ekPub,
		EKValidUntil: validUntil,
		EKSig:        ekSig,
		PeerID:       PeerIDFromIK(ikPub),
	}, nil
}

// IdentityFromRaw reconstructs Identity from persisted raw keys (e.g., passed from Android DataStore).
func IdentityFromRaw(ikPrivRaw, ekPriv []byte, ekValidUntil int64) (*Identity, error) {
	var ikPriv ed25519.PrivateKey
	switch len(ikPrivRaw) {
	case ed25519.SeedSize:
		ikPriv = ed25519.NewKeyFromSeed(ikPrivRaw)
	case ed25519.PrivateKeySize:
		ikPriv = ed25519.PrivateKey(append([]byte(nil), ikPrivRaw...))
	default:
		return nil, errors.New("invalid ed25519 private key length")
	}
	if len(ekPriv) != 32 {
		return nil, errors.New("invalid x25519 private key length")
	}
	ikPub := ikPriv.Public().(ed25519.PublicKey)
	ekPub, err := curve25519.X25519(ekPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	if ekValidUntil <= time.Now().Unix() {
		ekValidUntil = time.Now().Unix() + 365*86400
	}
	ekSig := ed25519.Sign(ikPriv, EKSigningPayload(ekPub, ekValidUntil))
	return &Identity{
		IKPriv:       ikPriv,
		IKPub:        ikPub,
		EKPriv:       append([]byte(nil), ekPriv...),
		EKPub:        ekPub,
		EKValidUntil: ekValidUntil,
		EKSig:        ekSig,
		PeerID:       PeerIDFromIK(ikPub),
	}, nil
}

func EKSigningPayload(ekPub []byte, validUntil int64) []byte {
	buf := make([]byte, 0, len(DomainEK)+len(ekPub)+8)
	buf = append(buf, DomainEK...)
	buf = append(buf, ekPub...)
	return binary.BigEndian.AppendUint64(buf, uint64(validUntil))
}

// VerifyEKSig verifies Ed25519 binding of a peer's X25519 signaling key.
func VerifyEKSig(ikPub ed25519.PublicKey, ekPub []byte, validUntil int64, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(ekPub) != 32 || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ikPub, EKSigningPayload(ekPub, validUntil), sig)
}

func AuthSigningPayload(challenge []byte, serverTS int64, domain string) []byte {
	buf := make([]byte, 0, len(DomainAuth)+len(challenge)+8+len(domain))
	buf = append(buf, DomainAuth...)
	buf = append(buf, challenge...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(serverTS))
	return append(buf, domain...)
}

func PresenceSigningPayload(jcs []byte) []byte {
	buf := make([]byte, 0, len(DomainPresence)+len(jcs))
	buf = append(buf, DomainPresence...)
	return append(buf, jcs...)
}

func SignalSigningPayload(to, from, msgID, nonce, ciphertext []byte) []byte {
	buf := make([]byte, 0, len(DomainSignal)+len(to)+len(from)+len(msgID)+len(nonce)+len(ciphertext))
	buf = append(buf, DomainSignal...)
	buf = append(buf, to...)
	buf = append(buf, from...)
	buf = append(buf, msgID...)
	buf = append(buf, nonce...)
	return append(buf, ciphertext...)
}

func TelemetrySigningPayload(jcs []byte) []byte {
	buf := make([]byte, 0, len(DomainTelemetry)+len(jcs))
	buf = append(buf, DomainTelemetry...)
	return append(buf, jcs...)
}

func ThanksSigningPayload(jcs []byte) []byte {
	buf := make([]byte, 0, len(DomainThanks)+len(jcs))
	buf = append(buf, DomainThanks...)
	return append(buf, jcs...)
}

// SealEnvelope encrypts plaintext for remoteEKPub using X25519 + HKDF-SHA256 + XChaCha20-Poly1305.
func SealEnvelope(ekPriv, remoteEKPub, plaintext []byte) (nonce, ciphertext []byte, err error) {
	key, err := deriveSignalKey(ekPriv, remoteEKPub)
	if err != nil {
		return nil, nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = aead.Seal(nil, nonce, plaintext, nil)
	return nonce, ciphertext, nil
}

// OpenEnvelope decrypts a signal_sealed ciphertext from remoteEKPub.
func OpenEnvelope(ekPriv, remoteEKPub, nonce, ciphertext []byte) ([]byte, error) {
	key, err := deriveSignalKey(ekPriv, remoteEKPub)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, nil)
}

func deriveSignalKey(ekPriv, remoteEKPub []byte) ([]byte, error) {
	shared, err := curve25519.X25519(ekPriv, remoteEKPub)
	if err != nil {
		return nil, err
	}
	r := hkdf.New(sha256.New, shared, nil, []byte(SignalEncInfo))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// DerivePunchKey computes HKDF-SHA256(X25519, salt=session_id||nonce_a||nonce_b, info="telepat-punch-v1").
func DerivePunchKey(ekPriv, remoteEKPub, sessionID, nonceA, nonceB []byte) ([]byte, error) {
	shared, err := curve25519.X25519(ekPriv, remoteEKPub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 0, len(sessionID)+len(nonceA)+len(nonceB))
	salt = append(salt, sessionID...)
	salt = append(salt, nonceA...)
	salt = append(salt, nonceB...)
	r := hkdf.New(sha256.New, shared, salt, []byte(PunchKeyInfo))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// PunchHMAC128 computes truncated 128-bit HMAC-SHA256 for PUNCH_PROBE / PUNCH_ACK.
func PunchHMAC128(key, header []byte) [16]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(header)
	var out [16]byte
	copy(out[:], mac.Sum(nil)[:16])
	return out
}

// SelfSignedCert generates an ephemeral self-signed X.509 certificate wrapping Identity.IKPub (Ed25519).
func SelfSignedCert(id *Identity) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id.PeerID[:16]},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"telepat.internal"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.IKPub, id.IKPriv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.IKPriv,
	}, nil
}

// PeerVerifyFunc authorizes an incoming client's Ed25519 identity during mTLS 1.3 handshake.
type PeerVerifyFunc func(peerID string, ikPub ed25519.PublicKey) error

// BuildExitTLSConfig creates a Zero-Trust mTLS 1.3 tls.Config for accepting inbound Client QUIC sessions.
// Only peers present in trustStore with CanConnectAsClient=true and Revoked=false are accepted.
func BuildExitTLSConfig(id *Identity, trustStore *TrustStore) (*tls.Config, error) {
	return BuildExitTLSConfigWithAuth(id, func(peerID string, ikPub ed25519.PublicKey) error {
		rec, ok := trustStore.Get(peerID)
		if !ok || rec.Revoked || !rec.CanConnectAsClient {
			return errors.New("peer not authorized as client in trust store")
		}
		if !ikPub.Equal(rec.IKPub) {
			return errors.New("peer public key mismatch")
		}
		return nil
	})
}

// BuildExitTLSConfigWithAuth creates a Zero-Trust mTLS 1.3 tls.Config delegating client identity
// authorization to verifyPeer (supporting both Trust Store and ephemeral Public Exit admissions).
func BuildExitTLSConfigWithAuth(id *Identity, verifyPeer PeerVerifyFunc) (*tls.Config, error) {
	cert, err := SelfSignedCert(id)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{ALPNTelepat},
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, ikPub, err := extractEd25519CertPeer(rawCerts)
			if err != nil {
				return err
			}
			return verifyPeer(peerID, ikPub)
		},
	}, nil
}

// BuildClientTLSConfig creates a Zero-Trust mTLS 1.3 tls.Config pinned strictly to expectedPeer's Ed25519 IKPub.
func BuildClientTLSConfig(id *Identity, expected TrustedPeer) (*tls.Config, error) {
	return BuildClientTLSConfigForKey(id, expected.PeerID, expected.IKPub)
}

// BuildClientTLSConfigForKey creates a Zero-Trust mTLS 1.3 tls.Config pinned strictly to (expectedPeerID, expectedIKPub).
func BuildClientTLSConfigForKey(id *Identity, expectedPeerID string, expectedIKPub ed25519.PublicKey) (*tls.Config, error) {
	cert, err := SelfSignedCert(id)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{ALPNTelepat},
		ServerName:         "telepat.internal",
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // Raw Ed25519 key pinned below in VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, ikPub, err := extractEd25519CertPeer(rawCerts)
			if err != nil {
				return err
			}
			if peerID != expectedPeerID || !ikPub.Equal(expectedIKPub) {
				return errors.New("exit peer Ed25519 key pin mismatch")
			}
			return nil
		},
	}, nil
}

// VerifiedPeerIdentity extracts the authenticated PeerID and Ed25519 public key from a completed mTLS ConnectionState.
func VerifiedPeerIdentity(state tls.ConnectionState) (string, ed25519.PublicKey, bool) {
	if len(state.PeerCertificates) == 0 {
		return "", nil, false
	}
	ikPub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(ikPub) != ed25519.PublicKeySize {
		return "", nil, false
	}
	return PeerIDFromIK(ikPub), ikPub, true
}

// VerifiedPeerID extracts the authenticated PeerID from a completed mTLS ConnectionState.
func VerifiedPeerID(state tls.ConnectionState) (string, bool) {
	id, _, ok := VerifiedPeerIdentity(state)
	return id, ok
}

func extractEd25519CertPeer(rawCerts [][]byte) (string, ed25519.PublicKey, error) {
	if len(rawCerts) == 0 {
		return "", nil, errors.New("missing peer certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", nil, fmt.Errorf("parse peer cert: %w", err)
	}
	ikPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(ikPub) != ed25519.PublicKeySize {
		return "", nil, errors.New("peer cert must use Ed25519 public key")
	}
	return PeerIDFromIK(ikPub), ikPub, nil
}

// BuildPeerInviteURI formats telepat://peer/v1?... for out-of-band key exchange.
func BuildPeerInviteURI(id *Identity, displayName string) string {
	name := strings.TrimSpace(displayName)
	if name == "" {
		name = "Telepat"
	}
	return fmt.Sprintf("telepat://peer/v1?ik=%s&ek=%s&exp=%d&sig=%s&name=%s",
		EncodeB64(id.IKPub),
		EncodeB64(id.EKPub),
		id.EKValidUntil,
		EncodeB64(id.EKSig),
		url.QueryEscape(name),
	)
}
