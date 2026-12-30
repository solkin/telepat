package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"telepat/coordinator/internal/protocol"
)

func genIK(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	return pub
}

func TestStoreInviteHashedAndOneTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Unix(1766960000, 0)
	st.SetClock(func() time.Time { return now })

	if _, _, err := st.CreateInvite("bad", 25*time.Hour); err == nil {
		t.Fatalf("expected error for ttl > 24h")
	}

	token, _, err := st.CreateInvite("Max", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Verify raw invite token is NEVER stored on disk.
	diskBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store.json: %v", err)
	}
	if strings.Contains(string(diskBytes), token) {
		t.Fatalf("raw invite token must not be persisted on disk")
	}

	// Unknown peer without invite rejected.
	ik1 := genIK(t)
	if _, err := st.AuthorizeOrRedeem(ik1, "ek1", now.Unix()+3600, "sig1", ""); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}

	// Redeem invite with ik1 succeeds.
	rec, err := st.AuthorizeOrRedeem(ik1, "ek1", now.Unix()+3600, "sig1", token)
	if err != nil {
		t.Fatalf("AuthorizeOrRedeem with valid invite failed: %v", err)
	}
	if rec.Label != "Max" || rec.PeerID != protocol.PeerIDFromIK(ik1) {
		t.Fatalf("unexpected peer record: %+v", rec)
	}

	// Second peer attempting to reuse the burned invite fails.
	ik2 := genIK(t)
	if _, err := st.AuthorizeOrRedeem(ik2, "ek2", now.Unix()+3600, "sig2", token); !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid on reuse, got %v", err)
	}

	// Expired invite fails.
	tokExp, _, err := st.CreateInvite("Exp", 10*time.Second)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	now = now.Add(11 * time.Second)
	if _, err := st.AuthorizeOrRedeem(ik2, "ek2", now.Unix()+3600, "sig2", tokExp); !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid after expiry, got %v", err)
	}

	// Reload from disk and verify persistence + revocation.
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if _, err := st2.AuthorizeOrRedeem(ik1, "ek1_new", now.Unix()+7200, "sig1_new", ""); err != nil {
		t.Fatalf("expected registered peer to auth after reload, got %v", err)
	}
	if err := st2.RevokePeer(rec.PeerID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if _, err := st2.AuthorizeOrRedeem(ik1, "ek1_new", now.Unix()+7200, "sig1_new", ""); !errors.Is(err, ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked, got %v", err)
	}
}

func TestStoreMailboxPersistenceBoundsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Unix(1766960000, 0)
	st.SetClock(func() time.Time { return now })

	env1 := protocol.SignalSealed{Type: protocol.TypeSignalSealed, To: "alice", From: "bob", MsgID: "m1", Ciphertext: "c1", StoreIfOffline: true}
	env2 := protocol.SignalSealed{Type: protocol.TypeSignalSealed, To: "alice", From: "bob", MsgID: "m2", Ciphertext: "c2", StoreIfOffline: true}
	env3 := protocol.SignalSealed{Type: protocol.TypeSignalSealed, To: "alice", From: "bob", MsgID: "m3", Ciphertext: "c3", StoreIfOffline: true}

	if err := st.EnqueueMailbox(env1, time.Hour); err != nil {
		t.Fatalf("enqueue env1: %v", err)
	}
	// Duplicate MsgID is ignored idempotently.
	if err := st.EnqueueMailbox(env1, time.Hour); err != nil {
		t.Fatalf("enqueue dup env1: %v", err)
	}
	if err := st.EnqueueMailbox(env2, time.Hour); err != nil {
		t.Fatalf("enqueue env2: %v", err)
	}
	// Third from same (bob -> alice) drops oldest (m1), keeping m2 & m3.
	if err := st.EnqueueMailbox(env3, time.Hour); err != nil {
		t.Fatalf("enqueue env3: %v", err)
	}

	// Reopen store from disk to verify persistence across coordinator restarts.
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	st2.SetClock(func() time.Time { return now })

	drained := st2.DrainMailbox("alice")
	if len(drained) != 2 || drained[0].MsgID != "m2" || drained[1].MsgID != "m3" {
		t.Fatalf("unexpected drained mailbox: %+v", drained)
	}
	if drained[0].StoreIfOffline {
		t.Fatalf("expected StoreIfOffline to be cleared on stored envelope")
	}
	if again := st2.DrainMailbox("alice"); len(again) != 0 {
		t.Fatalf("expected empty mailbox after drain, got %d", len(again))
	}

	// Expired entries are pruned and never delivered.
	if err := st2.EnqueueMailbox(env1, 10*time.Second); err != nil {
		t.Fatalf("enqueue expiring: %v", err)
	}
	now = now.Add(15 * time.Second)
	if removed := st2.PruneExpiredMailbox(); removed != 1 {
		t.Fatalf("expected 1 expired entry pruned, got %d", removed)
	}
	if drained := st2.DrainMailbox("alice"); len(drained) != 0 {
		t.Fatalf("expected 0 expired entries delivered, got %d", len(drained))
	}
}
