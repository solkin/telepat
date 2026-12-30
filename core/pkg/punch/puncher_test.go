package punch

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"telepat/core/pkg/udpmux"
)

func newTestPuncher(t *testing.T) (*udpmux.Mux, *Puncher, int) {
	t.Helper()
	raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	mux := udpmux.New(raw)
	t.Cleanup(func() { _ = mux.Close() })
	p := New(mux)
	return mux, p, raw.LocalAddr().(*net.UDPAddr).Port
}

func randomPunchParams(t *testing.T) ([8]byte, []byte) {
	t.Helper()
	var sid [8]byte
	key := make([]byte, 32)
	if _, err := rand.Read(sid[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return sid, key
}

// Regression test for the dual-reader sess.winCh race where the probe-sender goroutine could
// steal the single winning address from PunchWithRole and trigger false UNREACHABLE_NAT timeouts.
func TestPunchNoWinnerStolenUnderStress(t *testing.T) {
	_, pA, portA := newTestPuncher(t)
	_, pB, portB := newTestPuncher(t)

	candsA := []Candidate{{Addr: "127.0.0.1", Port: portA, Proto: "udp", Scope: "srflx", Priority: 60}}
	candsB := []Candidate{{Addr: "127.0.0.1", Port: portB, Proto: "udp", Scope: "srflx", Priority: 60}}

	for iter := 0; iter < 50; iter++ {
		sid, key := randomPunchParams(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Matches node.go: Exit runs background punch to open pinhole & answer PUNCH_PROBEs.
			_, _ = pB.PunchWithRole(ctx, sid, key, candsA, 0, true)
		}()

		winA, errA := pA.PunchWithRole(ctx, sid, key, candsB, 0, false)
		cancel()
		wg.Wait()

		if errA != nil {
			t.Fatalf("iter %d: client punch failed (possible winCh steal): %v", iter, errA)
		}
		if winA == nil || winA.Port != portB {
			t.Fatalf("iter %d: unexpected client winner %v (want port %d)", iter, winA, portB)
		}
	}
}

// Regression test for asymmetric third-party VPN routing:
// A 1-way PUNCH_PROBE arriving from a blackholed LAN/IPv6 address MUST NOT prematurely win
// or abort punching toward the real bidirectional srflx candidate.
func TestPunchIgnoresUnidirectionalAsymmetricProbe(t *testing.T) {
	_, pClient, portClient := newTestPuncher(t)
	_, pExit, portExit := newTestPuncher(t)

	// Blackhole socket simulates an asymmetric physical LAN/IPv6 peer whose replies vanish into tun0.
	blackhole, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	blackholePort := blackhole.LocalAddr().(*net.UDPAddr).Port

	sid, key := randomPunchParams(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Send a valid HMAC PUNCH_PROBE from blackhole immediately — blackhole never replies PUNCH_ACK!
	go func() {
		time.Sleep(15 * time.Millisecond)
		probe := BuildPunchPacket(udpmux.TypePunchProbe, sid, 1, key)
		_, _ = blackhole.WriteToUDP(probe, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: portClient})
	}()

	// Real Exit starts punching slightly later via the true bidirectional path.
	go func() {
		time.Sleep(120 * time.Millisecond)
		_, _ = pExit.PunchWithRole(ctx, sid, key, []Candidate{
			{Addr: "127.0.0.1", Port: portClient, Proto: "udp", Scope: "srflx", Priority: 60},
		}, 0, true)
	}()

	// Client has blackhole listed at higher priority than real Exit.
	winner, err := pClient.PunchWithRole(ctx, sid, key, []Candidate{
		{Addr: "127.0.0.1", Port: blackholePort, Proto: "udp", Scope: "lan", Priority: 100},
		{Addr: "127.0.0.1", Port: portExit, Proto: "udp", Scope: "srflx", Priority: 60},
	}, 0, false)
	if err != nil {
		t.Fatalf("client punch failed: %v", err)
	}
	if winner.Port == blackholePort {
		t.Fatalf("client falsely won on unidirectional blackhole port %d instead of real exit %d", blackholePort, portExit)
	}
	if winner.Port != portExit {
		t.Fatalf("expected winner port %d, got %d", portExit, winner.Port)
	}
}

// Verifies peer-reflexive 2-way confirmation when Exit punches from a Symmetric NAT port
// different from the STUN port advertised in remoteCandidates.
func TestPunchSymmetricExitPeerReflexive(t *testing.T) {
	_, pClient, portClient := newTestPuncher(t)
	_, pExit, actualExitPort := newTestPuncher(t)

	sid, key := randomPunchParams(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Exit punches Client from actualExitPort, while Client only knew a stale/wrong STUN port (port 1).
	go func() {
		_, _ = pExit.PunchWithRole(ctx, sid, key, []Candidate{
			{Addr: "127.0.0.1", Port: portClient, Proto: "udp", Scope: "srflx", Priority: 60},
		}, 20*time.Millisecond, true)
	}()

	winner, err := pClient.PunchWithRole(ctx, sid, key, []Candidate{
		{Addr: "127.0.0.1", Port: 1, Proto: "udp", Scope: "srflx", Priority: 60},
	}, 0, false)
	if err != nil {
		t.Fatalf("peer-reflexive punch failed: %v", err)
	}
	if winner.Port != actualExitPort {
		t.Fatalf("expected peer-reflexive exit port %d, got %d", actualExitPort, winner.Port)
	}
}

func TestGatherLocalCandidatesExcludesLocalOverForeignVPN(t *testing.T) {
	stunRes := udpmux.NATResult{
		NATType:  "eim_cone",
		Endpoint: netip.MustParseAddrPort("198.51.100.42:45000"),
	}
	cands := GatherLocalCandidatesWithOptions(51234, stunRes, false)
	if len(cands) != 1 {
		t.Fatalf("expected strictly 1 STUN candidate over foreign VPN, got %d: %+v", len(cands), cands)
	}
	if cands[0].Addr != "198.51.100.42" || cands[0].Port != 45000 || cands[0].Scope != "srflx" {
		t.Fatalf("unexpected candidate: %+v", cands[0])
	}

	// Verify expandTargets preserves srflx even when >16 higher-priority LAN candidates are present.
	many := make([]Candidate, 0, 22)
	for i := 1; i <= 20; i++ {
		many = append(many, Candidate{
			Addr:     fmt.Sprintf("192.168.1.%d", i),
			Port:     50000 + i,
			Proto:    "udp",
			Scope:    "lan",
			Priority: 100,
		})
	}
	many = append(many, Candidate{
		Addr:     "198.51.100.42",
		Port:     45000,
		Proto:    "udp",
		Scope:    "srflx",
		Priority: 60,
	})
	targets := expandTargets(many, nil)
	foundSrflx := false
	for _, tgt := range targets {
		if tgt.IP.String() == "198.51.100.42" && tgt.Port == 45000 {
			foundSrflx = true
			break
		}
	}
	if !foundSrflx {
		t.Fatalf("expandTargets crowded out srflx candidate: %+v", targets)
	}
}

func TestPunchSecurityCandidateFilteringAndNoLoopbackLeak(t *testing.T) {
	// GatherLocalCandidatesWithOptions MUST NOT include loopback (127.0.0.1 / ::1) in production.
	stunRes := udpmux.NATResult{
		NATType:  "eim_cone",
		Endpoint: netip.MustParseAddrPort("93.184.216.34:45000"),
	}
	cands := GatherLocalCandidatesWithOptions(51234, stunRes, true)
	for _, c := range cands {
		ap, err := netip.ParseAddr(c.Addr)
		if err == nil && ap.IsLoopback() {
			t.Fatalf("GatherLocalCandidatesWithOptions leaked loopback candidate: %+v", c)
		}
	}

	// expandTargets with strict public filter MUST drop LAN, loopback, multicast, broadcast, and blocked ports.
	attackCands := []Candidate{
		{Addr: "127.0.0.1", Port: 8080, Scope: "lan", Priority: 100},
		{Addr: "192.168.1.1", Port: 53, Scope: "lan", Priority: 100},
		{Addr: "10.0.0.1", Port: 1900, Scope: "lan", Priority: 100},
		{Addr: "224.0.0.251", Port: 5353, Scope: "lan", Priority: 100},
		{Addr: "255.255.255.255", Port: 67, Scope: "lan", Priority: 100},
		{Addr: "fe80::1%wlan0", Port: 5353, Scope: "ipv6", Priority: 100},
		{Addr: "93.184.216.34", Port: 443, Scope: "srflx", Priority: 60},
	}
	publicOnly := func(addr netip.Addr, port uint16) bool {
		return !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && port != 53 && port != 1900
	}
	targets := expandTargets(attackCands, publicOnly)
	if len(targets) != 1 || targets[0].IP.String() != "93.184.216.34" || targets[0].Port != 443 {
		t.Fatalf("expected only 93.184.216.34:443 after filter, got %+v", targets)
	}
}
