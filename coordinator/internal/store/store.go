package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"telepat/coordinator/internal/protocol"
)

var (
	ErrPeerNotFound   = errors.New("peer not found")
	ErrPeerRevoked    = errors.New("peer revoked")
	ErrInviteInvalid  = errors.New("invite invalid or expired")
	ErrInviteExpired  = errors.New("invite expired")
	ErrPeerAlreadyReg = errors.New("peer already registered")
)

// PeerRecord stores an allowlisted peer's identity and latest verified X25519 key.
type PeerRecord struct {
	PeerID       string `json:"peer_id"`
	IKPub        string `json:"ik_pub"`
	EKPub        string `json:"ek_pub,omitempty"`
	EKValidUntil int64  `json:"ek_valid_until,omitempty"`
	EKSig        string `json:"ek_sig,omitempty"`
	Label        string `json:"label,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	Revoked      bool   `json:"revoked"`
}

// InviteRecord stores only the SHA-256 hash of a one-time coord_invite token.
type InviteRecord struct {
	TokenHash string `json:"token_hash"`
	Label     string `json:"label,omitempty"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

const (
	MaxMailboxTTL           = 7 * 24 * time.Hour
	MaxMailboxPerPeer       = 16
	MaxMailboxPerSenderPair = 2
	MaxMailboxTotal         = 8192
)

// MailboxEntry holds an opaque E2E-encrypted signal_sealed envelope waiting for an offline peer.
type MailboxEntry struct {
	Envelope  protocol.SignalSealed `json:"envelope"`
	StoredAt  int64                 `json:"stored_at"`
	ExpiresAt int64                 `json:"expires_at"`
}

type persistedData struct {
	Version int                        `json:"version"`
	Peers   map[string]*PeerRecord     `json:"peers"`
	Invites map[string]*InviteRecord   `json:"invites"`
	Mailbox map[string][]*MailboxEntry `json:"mailbox,omitempty"`
}

// Store provides thread-safe atomic JSON persistence for allowlisted peers and one-time invites.
type Store struct {
	mu    sync.RWMutex
	path  string
	nowFn func() time.Time
	data  persistedData
}

// Open loads an existing store file or initializes an empty one at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	s := &Store{
		path:  path,
		nowFn: time.Now,
		data: persistedData{
			Version: 1,
			Peers:   make(map[string]*PeerRecord),
			Invites: make(map[string]*InviteRecord),
			Mailbox: make(map[string][]*MailboxEntry),
		},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return s, nil
		}
		return nil, fmt.Errorf("read store: %w", err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("parse store: %w", err)
		}
		if s.data.Peers == nil {
			s.data.Peers = make(map[string]*PeerRecord)
		}
		if s.data.Invites == nil {
			s.data.Invites = make(map[string]*InviteRecord)
		}
		if s.data.Mailbox == nil {
			s.data.Mailbox = make(map[string][]*MailboxEntry)
		}
	}
	return s, nil
}

// SetClock overrides the time source (for tests).
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nowFn = fn
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateInvite generates a 256-bit one-time invite token, stores only its SHA-256 hash,
// and returns the raw token for out-of-band delivery.
func (s *Store) CreateInvite(label string, ttl time.Duration) (string, InviteRecord, error) {
	if ttl <= 0 || ttl > 24*time.Hour {
		return "", InviteRecord{}, errors.New("invite ttl must be in (0, 24h]")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", InviteRecord{}, fmt.Errorf("generate invite: %w", err)
	}
	token := protocol.EncodeB64(raw)
	hash := hashToken(token)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	s.pruneExpiredInvitesLocked(now)

	rec := &InviteRecord{
		TokenHash: hash,
		Label:     label,
		CreatedAt: now,
		ExpiresAt: now + int64(ttl.Seconds()),
	}
	s.data.Invites[hash] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.data.Invites, hash)
		return "", InviteRecord{}, err
	}
	return token, *rec, nil
}

// AddPeer directly allowlists an Ed25519 public key (idempotently un-revokes if needed? No: explicit error if exists).
func (s *Store) AddPeer(ikPub ed25519.PublicKey, label string) (PeerRecord, error) {
	if len(ikPub) != ed25519.PublicKeySize {
		return PeerRecord{}, errors.New("invalid ed25519 public key length")
	}
	peerID := protocol.PeerIDFromIK(ikPub)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.data.Peers[peerID]; exists {
		return PeerRecord{}, ErrPeerAlreadyReg
	}
	rec := &PeerRecord{
		PeerID:    peerID,
		IKPub:     protocol.EncodeB64(ikPub),
		Label:     label,
		CreatedAt: s.nowFn().Unix(),
		Revoked:   false,
	}
	s.data.Peers[peerID] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.data.Peers, peerID)
		return PeerRecord{}, err
	}
	return *rec, nil
}

const maxOpenRegisteredPeers = 10_000

// AuthorizeOrRedeem checks whether ikPub is allowlisted and not revoked.
// If not yet registered and inviteToken is non-empty, atomically redeems the one-time invite
// (burning it on success) and binds ikPub to the allowlist.
// Also updates the peer's verified EKPub/EKValidUntil/EKSig metadata.
func (s *Store) AuthorizeOrRedeem(
	ikPub ed25519.PublicKey,
	ekPubB64 string,
	ekValidUntil int64,
	ekSigB64 string,
	inviteToken string,
) (PeerRecord, error) {
	return s.AuthorizeOrRedeemWithMode(ikPub, ekPubB64, ekValidUntil, ekSigB64, inviteToken, false)
}

// AuthorizeOrRedeemWithMode behaves like AuthorizeOrRedeem, and when openRegistration is true,
// automatically admits new valid Ed25519 peers without requiring a one-time invite token
// (up to maxOpenRegisteredPeers). Revoked peers are ALWAYS rejected.
func (s *Store) AuthorizeOrRedeemWithMode(
	ikPub ed25519.PublicKey,
	ekPubB64 string,
	ekValidUntil int64,
	ekSigB64 string,
	inviteToken string,
	openRegistration bool,
) (PeerRecord, error) {
	peerID := protocol.PeerIDFromIK(ikPub)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	rec, exists := s.data.Peers[peerID]
	if exists {
		if rec.Revoked {
			return PeerRecord{}, ErrPeerRevoked
		}
		if rec.EKPub != ekPubB64 || rec.EKValidUntil != ekValidUntil || rec.EKSig != ekSigB64 {
			prevEK, prevValid, prevSig := rec.EKPub, rec.EKValidUntil, rec.EKSig
			rec.EKPub = ekPubB64
			rec.EKValidUntil = ekValidUntil
			rec.EKSig = ekSigB64
			if err := s.saveLocked(); err != nil {
				rec.EKPub, rec.EKValidUntil, rec.EKSig = prevEK, prevValid, prevSig
				return PeerRecord{}, err
			}
		}
		return *rec, nil
	}

	if inviteToken == "" {
		if !openRegistration {
			return PeerRecord{}, ErrPeerNotFound
		}
		if len(s.data.Peers) >= maxOpenRegisteredPeers {
			return PeerRecord{}, errors.New("coordinator peer capacity reached")
		}
		newRec := &PeerRecord{
			PeerID:       peerID,
			IKPub:        protocol.EncodeB64(ikPub),
			EKPub:        ekPubB64,
			EKValidUntil: ekValidUntil,
			EKSig:        ekSigB64,
			Label:        "open",
			CreatedAt:    now,
			Revoked:      false,
		}
		s.data.Peers[peerID] = newRec
		if err := s.saveLocked(); err != nil {
			delete(s.data.Peers, peerID)
			return PeerRecord{}, err
		}
		return *newRec, nil
	}

	s.pruneExpiredInvitesLocked(now)
	hash := hashToken(inviteToken)
	inv, ok := s.data.Invites[hash]
	if !ok {
		return PeerRecord{}, ErrInviteInvalid
	}
	if inv.ExpiresAt <= now {
		delete(s.data.Invites, hash)
		_ = s.saveLocked()
		return PeerRecord{}, ErrInviteExpired
	}

	// Atomically consume invite and register peer.
	newRec := &PeerRecord{
		PeerID:       peerID,
		IKPub:        protocol.EncodeB64(ikPub),
		EKPub:        ekPubB64,
		EKValidUntil: ekValidUntil,
		EKSig:        ekSigB64,
		Label:        inv.Label,
		CreatedAt:    now,
		Revoked:      false,
	}
	delete(s.data.Invites, hash)
	s.data.Peers[peerID] = newRec
	if err := s.saveLocked(); err != nil {
		// Roll back in-memory mutation if disk write fails.
		delete(s.data.Peers, peerID)
		s.data.Invites[hash] = inv
		return PeerRecord{}, err
	}
	return *newRec, nil
}

// GetPeer returns a copy of the peer record if present.
func (s *Store) GetPeer(peerID string) (PeerRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.data.Peers[peerID]
	if !ok {
		return PeerRecord{}, false
	}
	return *rec, true
}

// RevokePeer marks a peer as revoked and persists the change.
func (s *Store) RevokePeer(peerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.data.Peers[peerID]
	if !ok {
		return ErrPeerNotFound
	}
	if rec.Revoked {
		return nil
	}
	rec.Revoked = true
	if err := s.saveLocked(); err != nil {
		rec.Revoked = false
		return err
	}
	return nil
}

// ListPeers returns all allowlisted peers sorted by CreatedAt then PeerID.
func (s *Store) ListPeers() []PeerRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PeerRecord, 0, len(s.data.Peers))
	for _, r := range s.data.Peers {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].PeerID < out[j].PeerID
	})
	return out
}

func (s *Store) pruneExpiredInvitesLocked(now int64) {
	for h, inv := range s.data.Invites {
		if inv.ExpiresAt <= now {
			delete(s.data.Invites, h)
		}
	}
}

// EnqueueMailbox stores an opaque E2E signal_sealed envelope for an offline recipient.
// Bounds memory/disk per sender-recipient pair, per recipient, and globally.
func (s *Store) EnqueueMailbox(env protocol.SignalSealed, ttl time.Duration) error {
	if ttl <= 0 || ttl > MaxMailboxTTL {
		ttl = MaxMailboxTTL
	}
	// Strip StoreIfOffline flag on the stored copy to keep delivered wire format clean.
	env.StoreIfOffline = false

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	s.pruneExpiredMailboxLocked(now)

	// Deduplicate exact MsgID and bound per-(From, To) pair (keep newest entries).
	queue := s.data.Mailbox[env.To]
	for _, existing := range queue {
		if existing.Envelope.MsgID == env.MsgID {
			return nil
		}
	}

	// Count total entries across all peers.
	total := 0
	for _, q := range s.data.Mailbox {
		total += len(q)
	}
	if total >= MaxMailboxTotal {
		return errors.New("mailbox capacity reached")
	}

	// Enforce per-(From, To) cap by dropping oldest from the same sender.
	sameSenderIndices := make([]int, 0, MaxMailboxPerSenderPair)
	for i, existing := range queue {
		if existing.Envelope.From == env.From {
			sameSenderIndices = append(sameSenderIndices, i)
		}
	}
	if len(sameSenderIndices) >= MaxMailboxPerSenderPair {
		dropIdx := sameSenderIndices[0]
		queue = append(queue[:dropIdx], queue[dropIdx+1:]...)
	}

	// Enforce per-recipient cap by dropping the oldest queued message.
	if len(queue) >= MaxMailboxPerPeer {
		queue = queue[len(queue)-MaxMailboxPerPeer+1:]
	}

	prevQueue := s.data.Mailbox[env.To]
	entry := &MailboxEntry{
		Envelope:  env,
		StoredAt:  now,
		ExpiresAt: now + int64(ttl.Seconds()),
	}
	s.data.Mailbox[env.To] = append(queue, entry)
	if err := s.saveLocked(); err != nil {
		if prevQueue == nil {
			delete(s.data.Mailbox, env.To)
		} else {
			s.data.Mailbox[env.To] = prevQueue
		}
		return err
	}
	return nil
}

// DrainMailbox atomically retrieves and clears all unexpired queued envelopes for peerID.
func (s *Store) DrainMailbox(peerID string) []protocol.SignalSealed {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	queue := s.data.Mailbox[peerID]
	if len(queue) == 0 {
		return nil
	}
	delete(s.data.Mailbox, peerID)
	_ = s.saveLocked()

	out := make([]protocol.SignalSealed, 0, len(queue))
	for _, entry := range queue {
		if entry.ExpiresAt > now {
			out = append(out, entry.Envelope)
		}
	}
	return out
}

// PruneExpiredMailbox removes expired mailbox entries and persists if anything changed.
func (s *Store) PruneExpiredMailbox() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	removed := s.pruneExpiredMailboxLocked(now)
	if removed > 0 {
		_ = s.saveLocked()
	}
	return removed
}

func (s *Store) pruneExpiredMailboxLocked(now int64) int {
	removed := 0
	for pid, queue := range s.data.Mailbox {
		kept := queue[:0]
		for _, entry := range queue {
			if entry.ExpiresAt > now {
				kept = append(kept, entry)
			} else {
				removed++
			}
		}
		if len(kept) == 0 {
			delete(s.data.Mailbox, pid)
		} else {
			s.data.Mailbox[pid] = kept
		}
	}
	return removed
}

func (s *Store) saveLocked() error {
	payload, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal store: %w", err)
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".store-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp store: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp store: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return fmt.Errorf("write temp store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp store: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp store: %w", err)
	}
	return nil
}
