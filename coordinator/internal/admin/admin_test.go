package admin_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"telepat/coordinator/internal/admin"
	"telepat/coordinator/internal/protocol"
	"telepat/coordinator/internal/store"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	// Keep Unix socket paths < 100 bytes on macOS (sun_path limit is 104 bytes).
	dir, err := os.MkdirTemp("/tmp", "tp-adm-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestAdminUnixSocketAndOfflineFallback(t *testing.T) {
	dir := shortTempDir(t)
	storePath := filepath.Join(dir, "store.json")
	sockPath := filepath.Join(dir, "admin.sock")

	// Path length guard.
	if _, err := admin.Start(filepath.Join("/tmp", strings.Repeat("a", 105)+".sock"), nil, nil); err == nil {
		t.Fatalf("expected error for unix socket path >= 100 bytes")
	}

	// Offline fallback (daemon not running).
	cli := admin.NewClient(sockPath, storePath)
	inv, err := cli.CreateInvite("OfflineInvite", time.Hour)
	if err != nil || inv.Token == "" {
		t.Fatalf("offline CreateInvite failed: %v", err)
	}

	// Start live daemon and verify Unix socket path.
	st, err := store.Open(storePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	srv, err := admin.Start(sockPath, st, nil)
	if err != nil {
		t.Fatalf("admin.Start: %v", err)
	}
	defer srv.Close(context.Background())

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	rec, err := cli.AddPeer(protocol.EncodeB64(pub), "LivePeer")
	if err != nil {
		t.Fatalf("live AddPeer failed: %v", err)
	}
	peers, err := cli.ListPeers()
	if err != nil || len(peers) != 1 || peers[0].PeerID != rec.PeerID {
		t.Fatalf("unexpected ListPeers: %+v err=%v", peers, err)
	}
	if err := cli.RevokePeer(rec.PeerID); err != nil {
		t.Fatalf("live RevokePeer failed: %v", err)
	}
	peers, _ = cli.ListPeers()
	if !peers[0].Revoked {
		t.Fatalf("expected peer to be marked revoked")
	}
}
