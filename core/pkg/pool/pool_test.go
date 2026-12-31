package pool

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/signal"
)

func addTrustedPeer(t *testing.T, ts *tpcrypto.TrustStore, label string) string {
	t.Helper()
	id, err := tpcrypto.GenerateIdentity(time.Now().Unix())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if err := ts.Upsert(tpcrypto.TrustedPeer{
		PeerID:             id.PeerID,
		IKPub:              id.IKPub,
		EKPub:              id.EKPub,
		EKValidUntil:       id.EKValidUntil,
		Name:               label,
		CanUseAsExit:       true,
		CanConnectAsClient: true,
		MaxStreams:         64,
	}); err != nil {
		t.Fatalf("upsert %s: %v", label, err)
	}
	return id.PeerID
}

func pubPeer(id, country string, loadPct int) signal.PeerPresence {
	return signal.PeerPresence{
		PeerID:          id,
		ObservedCountry: country,
		ExitReady:       true,
		PublicExit:      true,
		IsPublic:        true,
		LoadPct:         loadPct,
		MaxClients:      5,
		NetKind:         "wifi",
		Charging:        true,
		HasIPv6:         true,
	}
}

func trustedPeer(id, country string, loadPct int) signal.PeerPresence {
	return signal.PeerPresence{
		PeerID:          id,
		ObservedCountry: country,
		ExitReady:       true,
		LoadPct:         loadPct,
		MaxClients:      5,
		NetKind:         "wifi",
	}
}

func TestRegionProximityScoreOrdering(t *testing.T) {
	if got := RegionProximityScore("de", "DE"); got != GeoScoreSameCountry {
		t.Fatalf("same country score = %d, want %d", got, GeoScoreSameCountry)
	}
	if got := RegionProximityScore("DE", "ZZ"); got != 0 {
		t.Fatalf("unknown country ZZ score = %d, want 0", got)
	}
	if got := RegionProximityScore("", "DE"); got != 0 {
		t.Fatalf("empty target score = %d, want 0", got)
	}

	nl := RegionProximityScore("DE", "NL")
	fr := RegionProximityScore("DE", "FR")
	es := RegionProximityScore("DE", "ES")
	tr := RegionProximityScore("DE", "TR")
	us := RegionProximityScore("DE", "US")
	au := RegionProximityScore("DE", "AU")

	if !(GeoScoreSameCountry > nl && nl > fr && fr > es && es > tr && tr > us && us > au) {
		t.Fatalf("unexpected DE proximity ordering: DE=%d NL=%d FR=%d ES=%d TR=%d US=%d AU=%d",
			GeoScoreSameCountry, nl, fr, es, tr, us, au)
	}

	my := RegionProximityScore("SG", "MY")
	th := RegionProximityScore("SG", "TH")
	jp := RegionProximityScore("SG", "JP")
	de := RegionProximityScore("SG", "DE")
	if !(my > th && th > jp && jp > de) {
		t.Fatalf("unexpected SG proximity ordering: MY=%d TH=%d JP=%d DE=%d", my, th, jp, de)
	}
}

func TestPickBestCandidateSameCountryBeatsDistantIdlePeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := New(ctx, Config{TrustStore: tpcrypto.NewTrustStore()})
	m.mu.Lock()
	m.enabled = true
	m.allowPublic = true
	m.preferredPeerID = "de-primary"
	m.preferredCountry = "DE"
	// Primary dropped & is on cooldown.
	m.cooldown["de-primary"] = time.Now().Add(10 * time.Second)
	// Loaded same-country backup vs completely idle US peer with IPv6 + charging + wifi.
	m.publicRoster["de-backup"] = signal.PeerPresence{
		PeerID: "de-backup", ObservedCountry: "DE", ExitReady: true, PublicExit: true,
		LoadPct: 80, MaxClients: 5, NetKind: "cellular",
	}
	m.publicRoster["us-idle"] = pubPeer("us-idle", "US", 0)
	m.publicRoster["nl-near"] = pubPeer("nl-near", "NL", 0)

	got := m.pickBestCandidateLocked(map[string]bool{})
	m.mu.Unlock()

	if got != "de-backup" {
		t.Fatalf("expected same-country de-backup, got %q", got)
	}
}

func TestPickBestCandidateNearbyRegionWhenSameCountryGone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := New(ctx, Config{TrustStore: tpcrypto.NewTrustStore()})
	m.mu.Lock()
	m.enabled = true
	m.allowPublic = true
	m.preferredPeerID = "de-primary"
	m.preferredCountry = "DE"
	m.publicRoster["us-idle"] = pubPeer("us-idle", "US", 0)
	m.publicRoster["jp-idle"] = pubPeer("jp-idle", "JP", 0)
	m.publicRoster["nl-near"] = pubPeer("nl-near", "NL", 30)
	m.publicRoster["es-mid"] = pubPeer("es-mid", "ES", 10)

	first := m.pickBestCandidateLocked(map[string]bool{})
	second := m.pickBestCandidateLocked(map[string]bool{first: true})
	third := m.pickBestCandidateLocked(map[string]bool{first: true, second: true})
	m.mu.Unlock()

	if first != "nl-near" {
		t.Fatalf("expected closest neighbor nl-near first, got %q", first)
	}
	if second != "es-mid" {
		t.Fatalf("expected regional fallback es-mid second, got %q", second)
	}
	if third != "us-idle" {
		t.Fatalf("expected closer intercontinental fallback us-idle third, got %q", third)
	}
}

func TestPickBestCandidateInheritsCountryFromPresenceWhenHintEmpty(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := New(ctx, Config{TrustStore: tpcrypto.NewTrustStore()})
	m.UpdatePublicPeerOnline(pubPeer("sg-1", "SG", 10))
	m.UpdatePublicPeerOnline(pubPeer("my-1", "MY", 10))
	m.UpdatePublicPeerOnline(pubPeer("de-1", "DE", 0))

	m.mu.Lock()
	m.enabled = true
	m.allowPublic = true
	m.preferredPeerID = "sg-1"
	m.preferredCountry = m.resolveCountryLocked("sg-1", "")
	// Now sg-1 goes offline.
	delete(m.publicRoster, "sg-1")
	got := m.pickBestCandidateLocked(map[string]bool{})
	anchored := m.preferredCountry
	m.mu.Unlock()

	if anchored != "SG" {
		t.Fatalf("expected preferredCountry anchored to SG, got %q", anchored)
	}
	if got != "my-1" {
		t.Fatalf("expected nearby Malaysia peer my-1 after SG drop, got %q", got)
	}
}

func TestPickBestCandidateRespectsTrustedScopeINV6(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts := tpcrypto.NewTrustStore()
	trustedDE := addTrustedPeer(t, ts, "trusted-de")
	trustedFR := addTrustedPeer(t, ts, "trusted-fr")
	trustedUS := addTrustedPeer(t, ts, "trusted-us")

	m := New(ctx, Config{TrustStore: ts})
	m.mu.Lock()
	m.enabled = true
	m.preferredPeerID = trustedDE
	m.preferredCountry = "DE"
	m.allowPublic = m.resolveAllowPublicLocked(trustedDE, false)
	m.roster[trustedFR] = trustedPeer(trustedFR, "FR", 20)
	m.roster[trustedUS] = trustedPeer(trustedUS, "US", 0)
	// Even though a same-country public peer exists, INV-6 forbids downgrading a Trusted session to Public.
	m.publicRoster["public-de"] = pubPeer("public-de", "DE", 0)

	got := m.pickBestCandidateLocked(map[string]bool{})
	m.mu.Unlock()

	if m.allowPublic {
		t.Fatalf("expected allowPublic=false for trusted peer")
	}
	if got != trustedFR {
		t.Fatalf("expected closest trusted peer trusted-fr (INV-6), got %q", got)
	}
}

func TestPickBestCandidatePrefersTrustedInSameRegionWhenPublicAllowed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts := tpcrypto.NewTrustStore()
	trustedNL := addTrustedPeer(t, ts, "trusted-nl")
	trustedAU := addTrustedPeer(t, ts, "trusted-au")

	m := New(ctx, Config{TrustStore: ts})
	m.mu.Lock()
	m.enabled = true
	m.allowPublic = true
	m.preferredPeerID = "public-de"
	m.preferredCountry = "DE"
	m.roster[trustedNL] = trustedPeer(trustedNL, "NL", 10)
	m.roster[trustedAU] = trustedPeer(trustedAU, "AU", 0)
	m.publicRoster["public-nl"] = pubPeer("public-nl", "NL", 10)

	// In NL, trusted-nl (+35) beats public-nl (even with public charging/ipv6 bonuses = +18).
	got := m.pickBestCandidateLocked(map[string]bool{})
	m.mu.Unlock()

	if got != trustedNL {
		t.Fatalf("expected trusted-nl over public-nl in same region, got %q", got)
	}
}

func TestCooldownRetrySchedulesRecoveryAfterHardDrop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dialAttempts atomic.Int32
	dialCh := make(chan string, 4)
	m := New(ctx, Config{
		TrustStore:     tpcrypto.NewTrustStore(),
		CooldownPeriod: 200 * time.Millisecond,
		Dial: func(
			_ context.Context,
			peerID string,
			_ bool,
			_ func(uint16, byte),
			_ func(string),
			_ func(uint32, proxy.TargetAddr, []byte),
		) (*proxy.PeerSession, error) {
			dialAttempts.Add(1)
			dialCh <- peerID
			return nil, errors.New("simulated transient error")
		},
	})
	defer m.Close()

	m.UpdatePublicPeerOnline(pubPeer("de-only", "DE", 10))
	m.mu.Lock()
	m.enabled = true
	m.allowPublic = true
	m.preferredPeerID = "de-only"
	m.preferredCountry = "DE"
	// Simulate hard drop putting the only peer in cooldown -> previously stuck in DEGRADED forever!
	m.cooldown["de-only"] = time.Now().Add(150 * time.Millisecond)
	m.state = StateDegraded
	m.mu.Unlock()

	m.reconcile()

	// Must automatically wake up and re-dial de-only after cooldown expires!
	select {
	case got := <-dialCh:
		if got != "de-only" {
			t.Fatalf("expected retry dial for de-only, got %q", got)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("stuck in DEGRADED: retryTimer did not fire after cooldown expired")
	}

	// OnNetworkRecovered must clear cooldown and trigger an immediate dial without waiting!
	m.mu.Lock()
	m.cooldown["de-only"] = time.Now().Add(10 * time.Second)
	m.mu.Unlock()
	m.OnNetworkRecovered()

	select {
	case got := <-dialCh:
		if got != "de-only" {
			t.Fatalf("expected immediate dial on OnNetworkRecovered, got %q", got)
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatal("OnNetworkRecovered did not bypass cooldown immediately")
	}
}

func TestDisableImmediatelyWakesWaitForPrimary(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := New(ctx, Config{TrustStore: tpcrypto.NewTrustStore()})
	m.mu.Lock()
	m.enabled = true
	m.state = StateDegraded
	m.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		_, err := m.DialTCP(ctx, proxy.TargetAddr{Host: "example.com", Port: 443})
		errCh <- err
	}()

	time.Sleep(40 * time.Millisecond)
	t0 := time.Now()
	m.Disable()

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrTunnelDown) {
			t.Fatalf("expected ErrTunnelDown, got %v", err)
		}
		if elapsed := time.Since(t0); elapsed > 300*time.Millisecond {
			t.Fatalf("Disable took %v to wake DialTCP waiter (expected immediate)", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("DialTCP remained blocked after Disable()")
	}
}

func TestSwitchPeerRejectsOfflineAndNonExitReadyFriends(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts := tpcrypto.NewTrustStore()
	offlineFriend := addTrustedPeer(t, ts, "offline-friend")
	notSharingFriend := addTrustedPeer(t, ts, "not-sharing-friend")
	onlineFriend := addTrustedPeer(t, ts, "online-friend")

	var dialAttempts atomic.Int32
	m := New(ctx, Config{
		TrustStore: ts,
		Dial: func(
			_ context.Context,
			_ string,
			_ bool,
			_ func(uint16, byte),
			_ func(string),
			_ func(uint32, proxy.TargetAddr, []byte),
		) (*proxy.PeerSession, error) {
			dialAttempts.Add(1)
			return nil, errors.New("should not dial offline peer")
		},
	})
	defer m.Close()

	// Friend is online on coordinator but NOT sharing (ExitReady=false).
	m.UpdatePeerOnline(signal.PeerPresence{
		PeerID:          notSharingFriend,
		ObservedCountry: "DE",
		ExitReady:       false,
	})
	m.UpdatePeerOnline(trustedPeer(onlineFriend, "NL", 10))

	if m.IsPeerOnlineExit(offlineFriend) {
		t.Fatal("offline friend must not be reported as online exit")
	}
	if m.IsPeerOnlineExit(notSharingFriend) {
		t.Fatal("non-exitReady friend must not be reported as online exit")
	}
	if !m.IsPeerOnlineExit(onlineFriend) {
		t.Fatal("online exitReady friend must be reported as online exit")
	}

	m.mu.Lock()
	m.enabled = true
	m.preferredPeerID = onlineFriend
	m.preferredCountry = "NL"
	m.mu.Unlock()

	if m.SwitchPeer(offlineFriend, "DE") {
		t.Fatal("SwitchPeer must reject offline friend")
	}
	if m.SwitchPeer(notSharingFriend, "DE") {
		t.Fatal("SwitchPeer must reject friend with ExitReady=false")
	}
	if m.SwitchPeer("unknown-public-offline", "US") {
		t.Fatal("SwitchPeer must reject offline public peer")
	}

	time.Sleep(60 * time.Millisecond)
	if dialAttempts.Load() != 0 {
		t.Fatalf("expected 0 dial attempts for offline peers, got %d", dialAttempts.Load())
	}

	m.mu.Lock()
	gotPref := m.preferredPeerID
	gotCountry := m.preferredCountry
	m.mu.Unlock()
	if gotPref != onlineFriend || gotCountry != "NL" {
		t.Fatalf("rejected SwitchPeer mutated state: preferredPeerID=%q preferredCountry=%q", gotPref, gotCountry)
	}
}

func TestOnCoordinatorDisconnectedClearsStalePresence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts := tpcrypto.NewTrustStore()
	friendID := addTrustedPeer(t, ts, "friend-1")

	m := New(ctx, Config{TrustStore: ts})
	defer m.Close()

	m.UpdatePeerOnline(trustedPeer(friendID, "DE", 10))
	m.UpdatePublicPeerOnline(pubPeer("pub-1", "NL", 5))

	if !m.IsPeerOnlineExit(friendID) || !m.IsPeerOnlineExit("pub-1") {
		t.Fatal("expected both peers online before coordinator disconnect")
	}

	m.OnCoordinatorDisconnected()

	if m.IsPeerOnlineExit(friendID) || m.IsPeerOnlineExit("pub-1") {
		t.Fatal("stale peers must not remain connectable after coordinator disconnect")
	}
	if m.HasOnlineExit(true) {
		t.Fatal("HasOnlineExit must be false after coordinator disconnect")
	}
}
