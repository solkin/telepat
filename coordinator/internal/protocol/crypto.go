package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Domain separation prefixes per RFC-0001 §3.3.A & §4.3.
const (
	DomainEK        = "telepat-ek-v1"
	DomainAuth      = "telepat-auth-v1"
	DomainPresence  = "telepat-presence-v1"
	DomainSignal    = "telepat-signal-v1"
	DomainTelemetry = "telepat-telemetry-v1"
	DomainThanks    = "telepat-thanks-v1"

	X25519KeySize = 32
)

// EncodeB64 encodes bytes as canonical unpadded base64url.
func EncodeB64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeB64Exact decodes unpadded base64url and verifies exact byte length.
func DecodeB64Exact(s string, expectedLen int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url: %w", err)
	}
	if len(b) != expectedLen {
		return nil, fmt.Errorf("unexpected decoded length: got %d, want %d", len(b), expectedLen)
	}
	// Reject non-canonical trailing bits by checking round-trip encoding.
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("non-canonical base64url encoding")
	}
	return b, nil
}

// DecodeB64Bounded decodes unpadded base64url within [minLen, maxLen].
func DecodeB64Bounded(s string, minLen, maxLen int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url: %w", err)
	}
	if len(b) < minLen || len(b) > maxLen {
		return nil, fmt.Errorf("decoded length %d outside [%d,%d]", len(b), minLen, maxLen)
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("non-canonical base64url encoding")
	}
	return b, nil
}

// PeerIDFromIK computes SHA-256(IK_pub) as 64 lowercase hex characters.
func PeerIDFromIK(ikPub ed25519.PublicKey) string {
	sum := sha256.Sum256(ikPub)
	return hex.EncodeToString(sum[:])
}

// AuthSigningPayload constructs "telepat-auth-v1" || challenge(32B) || uint64_be(ts) || domain.
func AuthSigningPayload(challenge []byte, serverTS int64, coordDomain string) []byte {
	buf := make([]byte, 0, len(DomainAuth)+len(challenge)+8+len(coordDomain))
	buf = append(buf, DomainAuth...)
	buf = append(buf, challenge...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(serverTS))
	buf = append(buf, coordDomain...)
	return buf
}

// VerifyAuthSig verifies a peer's Ed25519 challenge-response signature.
func VerifyAuthSig(ikPub ed25519.PublicKey, challenge []byte, serverTS int64, coordDomain string, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || len(challenge) != ChallengeBytes {
		return false
	}
	return ed25519.Verify(ikPub, AuthSigningPayload(challenge, serverTS, coordDomain), sig)
}

// EKSigningPayload constructs "telepat-ek-v1" || EK_pub(32B) || uint64_be(valid_until).
func EKSigningPayload(ekPub []byte, validUntil int64) []byte {
	buf := make([]byte, 0, len(DomainEK)+len(ekPub)+8)
	buf = append(buf, DomainEK...)
	buf = append(buf, ekPub...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(validUntil))
	return buf
}

// VerifyEKSig verifies Ed25519 binding of a peer's X25519 signaling key.
func VerifyEKSig(ikPub ed25519.PublicKey, ekPub []byte, validUntil int64, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(ekPub) != X25519KeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ikPub, EKSigningPayload(ekPub, validUntil), sig)
}

// PresenceSigningPayload constructs "telepat-presence-v1" || JCS(descriptor).
func PresenceSigningPayload(d PresenceDescriptor) ([]byte, error) {
	jcs, err := d.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, len(DomainPresence)+len(jcs))
	buf = append(buf, DomainPresence...)
	buf = append(buf, jcs...)
	return buf, nil
}

// VerifyPresenceSig verifies Ed25519 signature over a PresenceDescriptor.
func VerifyPresenceSig(ikPub ed25519.PublicKey, d PresenceDescriptor, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	payload, err := PresenceSigningPayload(d)
	if err != nil {
		return false
	}
	return ed25519.Verify(ikPub, payload, sig)
}

// SignalSigningPayload constructs "telepat-signal-v1" || to(32B) || from(32B) || msg_id(16B) || nonce(24B) || ciphertext.
func SignalSigningPayload(to, from, msgID, nonce, ciphertext []byte) []byte {
	buf := make([]byte, 0, len(DomainSignal)+len(to)+len(from)+len(msgID)+len(nonce)+len(ciphertext))
	buf = append(buf, DomainSignal...)
	buf = append(buf, to...)
	buf = append(buf, from...)
	buf = append(buf, msgID...)
	buf = append(buf, nonce...)
	buf = append(buf, ciphertext...)
	return buf
}

// VerifySignalSig verifies Ed25519 signature over an E2E-encrypted signal envelope.
func VerifySignalSig(ikPub ed25519.PublicKey, to, from, msgID, nonce, ciphertext, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize ||
		len(to) != PeerIDBytes ||
		len(from) != PeerIDBytes ||
		len(msgID) != SignalMsgIDBytes ||
		len(nonce) != SignalNonceBytes ||
		len(ciphertext) < MinSignalCiphertextLen ||
		len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ikPub, SignalSigningPayload(to, from, msgID, nonce, ciphertext), sig)
}

// TelemetrySigningPayload constructs "telepat-telemetry-v1" || JCS(payload).
func TelemetrySigningPayload(p TelemetryPayload) ([]byte, error) {
	jcs, err := p.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, len(DomainTelemetry)+len(jcs))
	buf = append(buf, DomainTelemetry...)
	buf = append(buf, jcs...)
	return buf, nil
}

// VerifyTelemetrySig verifies Ed25519 signature over a client's TelemetryPayload.
func VerifyTelemetrySig(ikPub ed25519.PublicKey, p TelemetryPayload, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	payload, err := TelemetrySigningPayload(p)
	if err != nil {
		return false
	}
	return ed25519.Verify(ikPub, payload, sig)
}

// ThanksSigningPayload constructs "telepat-thanks-v1" || JCS(payload).
func ThanksSigningPayload(p ThanksPayload) ([]byte, error) {
	jcs, err := p.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, len(DomainThanks)+len(jcs))
	buf = append(buf, DomainThanks...)
	buf = append(buf, jcs...)
	return buf, nil
}

// VerifyThanksSig verifies Ed25519 signature over a client's ThanksPayload.
func VerifyThanksSig(ikPub ed25519.PublicKey, p ThanksPayload, sig []byte) bool {
	if len(ikPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	payload, err := ThanksSigningPayload(p)
	if err != nil {
		return false
	}
	return ed25519.Verify(ikPub, payload, sig)
}
