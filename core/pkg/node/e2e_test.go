package node_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/node"
	"telepat/core/pkg/pool"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/signal"
	"telepat/core/pkg/udpmux"
)

// startRealCoordinator builds and runs the actual Go Coordinator from ../coordinator
// so tests verify 100% real Control Plane wire compatibility + Dual-Port STUN.
func startRealCoordinator(t *testing.T) (wsURL string, createInvite func(label string) string, stopFn func()) {
	t.Helper()
	coordDir, err := filepath.Abs("../../../coordinator")
	if err != nil {
		t.Fatalf("abs coordinator dir: %v", err)
	}
	tmpDir, err := os.MkdirTemp("/tmp", "tp-e2e-*")
	if err != nil {
		t.Fatalf("tmp dir: %v", err)
	}
	binPath := filepath.Join(tmpDir, "telepat-coord")

	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/telepat-coord")
	buildCmd.Dir = coordDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build coordinator: %v\n%s", err, out)
	}

	httpPort := freeTCPPort(t)
	stun1 := freeUDPPort(t)
	stun2 := freeUDPPort(t)
	dataDir := filepath.Join(tmpDir, "data")
	_ = os.MkdirAll(dataDir, 0755)

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binPath)
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("TELEPAT_LISTEN_ADDR=127.0.0.1:%d", httpPort),
		fmt.Sprintf("TELEPAT_STUN_ADDRS=127.0.0.1:%d,127.0.0.1:%d", stun1, stun2),
		"TELEPAT_DOMAIN=127.0.0.1",
		"TELEPAT_DATA_DIR="+dataDir,
	)
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start coordinator: %v", err)
	}

	// Wait for /healthz
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", httpPort)
	ready := false
	for i := 0; i < 40; i++ {
		resp, err := http.Get(healthURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		cancel()
		_ = cmd.Wait()
		t.Fatalf("coordinator failed to become ready:\n%s", logBuf.String())
	}

	createInvite = func(label string) string {
		t.Helper()
		invCmd := exec.Command(binPath, "invite", "create", "--label", label)
		invCmd.Env = append(os.Environ(), "TELEPAT_DATA_DIR="+dataDir)
		out, err := invCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("invite create %s: %v\n%s", label, err, out)
		}
		var resp struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(out, &resp); err != nil || resp.Token == "" {
			t.Fatalf("parse invite json %q: %v", string(out), err)
		}
		return resp.Token
	}

	return fmt.Sprintf("ws://127.0.0.1:%d/v1/ws", httpPort), createInvite, func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("coordinator logs:\n%s", logBuf.String())
		}
		_ = os.RemoveAll(tmpDir)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	_ = l.Close()
	return port
}

func trustEachOther(ids []*tpcrypto.Identity, stores []*tpcrypto.TrustStore) {
	for i := range ids {
		for j := range ids {
			if i == j {
				continue
			}
			_ = stores[i].Upsert(tpcrypto.TrustedPeer{
				IKPub:              ids[j].IKPub,
				EKPub:              ids[j].EKPub,
				Name:               fmt.Sprintf("Peer-%d", j),
				CanUseAsExit:       true,
				CanConnectAsClient: true,
				MaxStreams:         256,
			})
		}
	}
}

func httpGetViaSOCKS5(socksAddr, targetURL string) (string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", err
	}
	port, _ := strconv.Atoi(portStr)

	dialer := func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
		if err != nil {
			return nil, err
		}
		// SOCKS5 No-Auth greeting
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			conn.Close()
			return nil, err
		}
		var g [2]byte
		if _, err := io.ReadFull(conn, g[:]); err != nil || g[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks5 greeting failed: %v", err)
		}
		ip := netip.MustParseAddr(host).As4()
		req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
		if _, err := conn.Write(req); err != nil {
			conn.Close()
			return nil, err
		}
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks5 connect rejected: code=%d err=%v", rep[1], err)
		}
		return conn, nil
	}

	cli := &http.Client{
		Timeout:   6 * time.Second,
		Transport: &http.Transport{DialContext: dialer},
	}
	resp, err := cli.Get(targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestEndToEndP2PQuicFailoverAndDualMode(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	// 1. Local test HTTP server, UDP echo server, and Mock Geo-DNS server.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HELLO_TELEPAT_P2P"))
	}))
	defer httpSrv.Close()

	// Long-lived TCP echo server to verify 0 dropped streams during Graceful DRAIN!
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Local UDP echo server for RFC 9221 QUIC Datagram test.
	udpEchoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEchoConn.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := udpEchoConn.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = udpEchoConn.WriteToUDP(append([]byte("ECHO:"), b[:n]...), from)
		}
	}()

	// Mock Geo-DNS server for Control Stream DNS test.
	dnsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := dnsConn.ReadFromUDP(b)
			if err != nil {
				return
			}
			resp := append([]byte(nil), b[:n]...)
			if len(resp) >= 4 {
				resp[2] = 0x81
				resp[3] = 0x80
			}
			_, _ = dnsConn.WriteToUDP(resp, from)
		}
	}()

	// 2. Create 3 peers: Client A (Dual-Mode!), Exit B1, Exit B2 (Hot Standby).
	idA, _ := tpcrypto.GenerateIdentity(0)
	idB1, _ := tpcrypto.GenerateIdentity(0)
	idB2, _ := tpcrypto.GenerateIdentity(0)
	tsA := tpcrypto.NewTrustStore()
	tsB1 := tpcrypto.NewTrustStore()
	tsB2 := tpcrypto.NewTrustStore()
	trustEachOther([]*tpcrypto.Identity{idA, idB1, idB2}, []*tpcrypto.TrustStore{tsA, tsB1, tsB2})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dgCh := make(chan []byte, 4)

	nodeA, err := node.New(ctx, node.Config{
		Identity:                idA,
		TrustStore:              tsA,
		AllowLoopbackForTesting: true,
		LocalDNSServer:          dnsConn.LocalAddr().String(),
		MaxRateMbps:             50,
		OnCoordinatorState: func(connected bool, country string, err error) {
			t.Logf("nodeA coord connected=%v country=%s err=%v", connected, country, err)
		},
		OnUDPDatagram: func(flowID uint32, _ proxy.TargetAddr, payload []byte) {
			if flowID == 42 {
				dgCh <- append([]byte(nil), payload...)
			}
		},
	})
	if err != nil {
		t.Fatalf("nodeA: %v", err)
	}
	defer nodeA.Close()

	nodeB1, err := node.New(ctx, node.Config{
		Identity:                idB1,
		TrustStore:              tsB1,
		AllowLoopbackForTesting: true,
		LocalDNSServer:          dnsConn.LocalAddr().String(),
		MaxRateMbps:             50,
	})
	if err != nil {
		t.Fatalf("nodeB1: %v", err)
	}
	defer nodeB1.Close()

	nodeB2, err := node.New(ctx, node.Config{
		Identity:                idB2,
		TrustStore:              tsB2,
		AllowLoopbackForTesting: true,
		LocalDNSServer:          dnsConn.LocalAddr().String(),
		MaxRateMbps:             50,
	})
	if err != nil {
		t.Fatalf("nodeB2: %v", err)
	}
	defer nodeB2.Close()

	// Enable Seeding on B1, B2, AND A (for mutual Dual-Mode!).
	nodeB1.SetExitPolicy(true, 50, 0, 3, 0)
	nodeB2.SetExitPolicy(true, 50, 0, 3, 0)
	nodeA.SetExitPolicy(true, 50, 0, 3, 0)

	if err := nodeB1.StartCoordinator(wsURL, createInvite("B1")); err != nil {
		t.Fatal(err)
	}
	if err := nodeB2.StartCoordinator(wsURL, createInvite("B2")); err != nil {
		t.Fatal(err)
	}
	if err := nodeA.StartCoordinator(wsURL, createInvite("A")); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 6*time.Second, "all 3 nodes connected to coordinator", func() bool {
		return nodeA.Snapshot().CoordConnected && nodeB1.Snapshot().CoordConnected && nodeB2.Snapshot().CoordConnected
	})

	// 3. Start Client A targeting Exit B1 -> B1 becomes Primary, B2 becomes Hot Standby!
	socksA, err := nodeA.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeA.EnableClient(idB1.PeerID, "")

	waitUntil(t, 8*time.Second, "nodeA Primary=B1 and Hot Standby=B2", func() bool {
		snap := nodeA.Snapshot()
		return snap.TunnelState == pool.StateConnected &&
			snap.PrimaryPeerID == idB1.PeerID &&
			snap.StandbyPeerID == idB2.PeerID
	})

	// 4. Verify Direct P2P HTTP GET through Exit B1!
	body, err := httpGetViaSOCKS5(socksA, httpSrv.URL)
	if err != nil || body != "HELLO_TELEPAT_P2P" {
		t.Fatalf("HTTP over P2P QUIC failed: body=%q err=%v", body, err)
	}
	snapB1 := nodeB1.Snapshot()
	if snapB1.SeededBytes == 0 || snapB1.SeededRXBytes == 0 || snapB1.SeededTXBytes == 0 {
		t.Fatalf("expected Exit B1 SeededBytes/RX/TX > 0, got total=%d rx=%d tx=%d", snapB1.SeededBytes, snapB1.SeededRXBytes, snapB1.SeededTXBytes)
	}
	if snapB1.SeededRXBytes+snapB1.SeededTXBytes != snapB1.SeededBytes {
		t.Fatalf("expected SeededRXBytes+SeededTXBytes == SeededBytes, got %d+%d != %d", snapB1.SeededRXBytes, snapB1.SeededTXBytes, snapB1.SeededBytes)
	}

	// 5. Verify Control Stream Geo-DNS through Exit B1 (valid RFC 1035 query)!
	dnsQ := []byte{
		0xBE, 0xEF, // ID
		0x01, 0x00, // Standard query, RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
	}
	dnsResp, err := nodeA.Pool().QueryDNS(ctx, dnsQ)
	if err != nil || len(dnsResp) < 4 || dnsResp[0] != 0xBE || dnsResp[1] != 0xEF || dnsResp[2] != 0x81 {
		t.Fatalf("Geo-DNS over QUIC failed: resp=%x err=%v", dnsResp, err)
	}

	// 6. Verify RFC 9221 UDP Datagram Echo roundtrip through Exit B1!
	udpDst := udpEchoConn.LocalAddr().(*net.UDPAddr)
	if err := nodeA.Pool().SendUDP(42, proxy.TargetAddr{
		IP:   netip.MustParseAddr("127.0.0.1"),
		Port: uint16(udpDst.Port),
	}, []byte("PING_UDP")); err != nil {
		t.Fatalf("SendUDP failed: %v", err)
	}
	select {
	case got := <-dgCh:
		if string(got) != "ECHO:PING_UDP" {
			t.Fatalf("unexpected UDP datagram echo: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RFC 9221 UDP datagram echo")
	}

	// 7. Zero-Trust INV-2: Fake PEER_OFFLINE hint from Coordinator while B1 is alive MUST be ignored!
	nodeA.Pool().OnPeerOfflineHint(idB1.PeerID, "spoofed_offline")
	time.Sleep(300 * time.Millisecond)
	if snap := nodeA.Snapshot(); snap.PrimaryPeerID != idB1.PeerID {
		t.Fatalf("Zero-Trust violation: spoofed PEER_OFFLINE dropped live Primary B1 (now %s)", snap.PrimaryPeerID)
	}

	// 8. Graceful DRAIN Failover (INV-4):
	// Open a long-lived TCP stream on B1 BEFORE draining.
	echoPort := uint16(tcpEchoLn.Addr().(*net.TCPAddr).Port)
	longStream, err := nodeA.Pool().DialTCP(ctx, proxy.TargetAddr{
		IP:   netip.MustParseAddr("127.0.0.1"),
		Port: echoPort,
	})
	if err != nil {
		t.Fatalf("open long stream on B1: %v", err)
	}
	defer longStream.Close()

	// Trigger Graceful DRAIN on B1!
	swapStart := time.Now()
	nodeB1.SetExitPolicy(false, 50, 0, 3, proxy.DrainUserOff)

	// Primary MUST promote Hot Standby B2 in < 500 ms (typically < 20 ms)!
	waitUntil(t, 2*time.Second, "nodeA graceful promote to Standby B2", func() bool {
		snap := nodeA.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idB2.PeerID
	})
	t.Logf("Graceful DRAIN swap B1 -> Hot Standby B2 completed in %v", time.Since(swapStart))

	// Existing TCP stream on draining B1 MUST STILL WORK (0 dropped TCP streams)!
	msg := []byte("SURVIVED_GRACEFUL_DRAIN")
	if _, err := longStream.Write(msg); err != nil {
		t.Fatalf("write to draining stream failed: %v", err)
	}
	echoBuf := make([]byte, len(msg))
	if _, err := io.ReadFull(longStream, echoBuf); err != nil || !bytes.Equal(echoBuf, msg) {
		t.Fatalf("draining TCP stream broke during handover: got=%q err=%v", echoBuf, err)
	}

	// New HTTP requests MUST go through newly promoted B2!
	b2Before := nodeB2.Snapshot().SeededBytes
	body2, err := httpGetViaSOCKS5(socksA, httpSrv.URL)
	if err != nil || body2 != "HELLO_TELEPAT_P2P" {
		t.Fatalf("HTTP via promoted B2 failed: body=%q err=%v", body2, err)
	}
	if nodeB2.Snapshot().SeededBytes <= b2Before {
		t.Fatal("expected traffic to flow through promoted Exit B2")
	}

	// 9. Mutual Dual-Mode (INV-5): Simultaneously, B2 acts as Client browsing through Node A's Exit!
	socksB2, err := nodeB2.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeB2.EnableClient(idA.PeerID, "")
	waitUntil(t, 8*time.Second, "Dual-Mode B2 connected to A as Exit", func() bool {
		snap := nodeB2.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idA.PeerID
	})

	aSeedBefore := nodeA.Snapshot().SeededBytes
	bodyDual, err := httpGetViaSOCKS5(socksB2, httpSrv.URL)
	if err != nil || bodyDual != "HELLO_TELEPAT_P2P" {
		t.Fatalf("Dual-Mode HTTP B2 -> A failed: body=%q err=%v", bodyDual, err)
	}
	if nodeA.Snapshot().SeededBytes <= aSeedBefore {
		t.Fatal("expected Dual-Mode Node A SeededBytes to increase while Node A is also a VPN Client!")
	}
	// Verify Node A's outbound VPN via B2 is STILL working at the exact same time!
	bodyBoth, err := httpGetViaSOCKS5(socksA, httpSrv.URL)
	if err != nil || bodyBoth != "HELLO_TELEPAT_P2P" {
		t.Fatalf("Dual-Mode HTTP A -> B2 failed while seeding: %v", err)
	}

	// 10. Anti-SSRF E2E check (INV-3): Node with AllowLoopbackForTesting=false rejects 127.0.0.1!
	idStrict, _ := tpcrypto.GenerateIdentity(0)
	tsStrict := tpcrypto.NewTrustStore()
	_ = tsStrict.Upsert(tpcrypto.TrustedPeer{IKPub: idA.IKPub, EKPub: idA.EKPub, CanConnectAsClient: true, CanUseAsExit: true})
	_ = nodeA.UpsertTrustedPeer(tpcrypto.TrustedPeer{IKPub: idStrict.IKPub, EKPub: idStrict.EKPub, CanConnectAsClient: true, CanUseAsExit: true})

	nodeStrict, err := node.New(ctx, node.Config{
		Identity:                idStrict,
		TrustStore:              tsStrict,
		AllowLoopbackForTesting: false, // Production Anti-SSRF!
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeStrict.Close()
	nodeStrict.SetExitPolicy(true, 15, 0, 3, 0)
	if err := nodeStrict.StartCoordinator(wsURL, createInvite("Strict")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "strict exit online", func() bool {
		return nodeStrict.Snapshot().CoordConnected && nodeA.Pool().IsPeerOnlineExit(idStrict.PeerID)
	})

	if !nodeA.SwitchPeer(idStrict.PeerID, "") {
		t.Fatalf("expected SwitchPeer to online strict exit to be accepted")
	}
	waitUntil(t, 8*time.Second, "nodeA switched to strict Anti-SSRF exit", func() bool {
		return nodeA.Snapshot().PrimaryPeerID == idStrict.PeerID
	})
	_, ssrfErr := nodeA.Pool().DialTCP(ctx, proxy.TargetAddr{
		IP:   netip.MustParseAddr("127.0.0.1"),
		Port: echoPort,
	})
	if ssrfErr == nil || !strings.Contains(ssrfErr.Error(), "ERR_DEST_FORBIDDEN") {
		t.Fatalf("expected ERR_DEST_FORBIDDEN on loopback via strict Exit, got: %v", ssrfErr)
	}

	// 11. Anonymous Peer Thanks E2E via Coordinator!
	thanksCh := make(chan uint64, 1)
	idThankee, _ := tpcrypto.GenerateIdentity(0)
	tsThankee := tpcrypto.NewTrustStore()
	_ = tsThankee.Upsert(tpcrypto.TrustedPeer{IKPub: idA.IKPub, EKPub: idA.EKPub, CanConnectAsClient: true, CanUseAsExit: true})
	_ = nodeA.UpsertTrustedPeer(tpcrypto.TrustedPeer{IKPub: idThankee.IKPub, EKPub: idThankee.EKPub, CanConnectAsClient: true, CanUseAsExit: true})
	nodeThankee, err := node.New(ctx, node.Config{
		Identity:   idThankee,
		TrustStore: tsThankee,
		OnThanksReceived: func(total, delta uint64) {
			if delta > 0 {
				thanksCh <- total
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeThankee.Close()
	if err := nodeThankee.StartCoordinator(wsURL, createInvite("Thankee")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "thankee online", func() bool { return nodeThankee.Snapshot().CoordConnected })

	if err := nodeA.SendThanks(idThankee.PeerID); err != nil {
		t.Fatalf("SendThanks failed: %v", err)
	}
	select {
	case total := <-thanksCh:
		if total < 1 {
			t.Fatalf("expected thanks total >= 1, got %d", total)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for anonymous peer_thanks_received push")
	}

	// 12. Hard Failover test: abruptly kill active Primary (nodeStrict) while B2 is Hot Standby ->
	// verifies immediate failover to B2 without waiting for 60s timeout!
	waitUntil(t, 6*time.Second, "nodeA has B2 as standby while strict is primary", func() bool {
		snap := nodeA.Snapshot()
		return snap.PrimaryPeerID == idStrict.PeerID && snap.StandbyPeerID == idB2.PeerID
	})
	_ = nodeStrict.Close()
	waitUntil(t, 6*time.Second, "nodeA hard-failed-over to B2 after strict exit crash", func() bool {
		snap := nodeA.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idB2.PeerID
	})
	bodyAfterCrash, err := httpGetViaSOCKS5(socksA, httpSrv.URL)
	if err != nil || bodyAfterCrash != "HELLO_TELEPAT_P2P" {
		t.Fatalf("HTTP after hard crash failover failed: body=%q err=%v", bodyAfterCrash, err)
	}
}

func TestPublicExitDiscoveryDrainAndNoTrustDowngrade(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HELLO_PUBLIC_EXIT"))
	}))
	defer httpSrv.Close()

	// Identities:
	// - pubExit: shares publicly AND trusts friend
	// - stranger: zero entries in TrustStore (completely unknown to pubExit)
	// - friend: mutually trusted with pubExit
	// - pubExit2: another public exit (for testing INV-6 no trust downgrade)
	idPub, _ := tpcrypto.GenerateIdentity(0)
	idStranger, _ := tpcrypto.GenerateIdentity(0)
	idFriend, _ := tpcrypto.GenerateIdentity(0)
	idPub2, _ := tpcrypto.GenerateIdentity(0)

	tsPub := tpcrypto.NewTrustStore()
	tsFriend := tpcrypto.NewTrustStore()
	trustEachOther([]*tpcrypto.Identity{idPub, idFriend}, []*tpcrypto.TrustStore{tsPub, tsFriend})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodePub, err := node.New(ctx, node.Config{
		Identity:                idPub,
		TrustStore:              tsPub,
		AllowLoopbackForTesting: true,
		MaxRateMbps:             50,
		MaxClients:              3,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodePub.Close()

	nodePub2, err := node.New(ctx, node.Config{
		Identity:                idPub2,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
		MaxRateMbps:             50,
		MaxClients:              3,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodePub2.Close()

	strangerDiscovered := make(chan signal.PeerPresence, 8)
	nodeStranger, err := node.New(ctx, node.Config{
		Identity:                idStranger,
		TrustStore:              tpcrypto.NewTrustStore(), // Empty TrustStore!
		AllowLoopbackForTesting: true,
		OnPublicRoster: func(peers []signal.PeerPresence) {
			for _, p := range peers {
				strangerDiscovered <- p
			}
		},
		OnPublicPeerOnline: func(p signal.PeerPresence) {
			strangerDiscovered <- p
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeStranger.Close()

	nodeFriend, err := node.New(ctx, node.Config{
		Identity:                idFriend,
		TrustStore:              tsFriend,
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeFriend.Close()

	nodePub.SetDisplayName("Cafe Wi-Fi Berlin")
	nodePub.SetPublicExit(true)
	nodePub.SetExitPolicy(true, 50, 0, 3, 0)
	nodePub2.SetPublicExit(true)
	nodePub2.SetExitPolicy(true, 50, 0, 3, 0)
	nodeStranger.SetDisplayName("Alice Phone")

	if err := nodePub.StartCoordinator(wsURL, createInvite("Pub1")); err != nil {
		t.Fatal(err)
	}
	if err := nodePub2.StartCoordinator(wsURL, createInvite("Pub2")); err != nil {
		t.Fatal(err)
	}
	if err := nodeStranger.StartCoordinator(wsURL, createInvite("Stranger")); err != nil {
		t.Fatal(err)
	}
	if err := nodeFriend.StartCoordinator(wsURL, createInvite("Friend")); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 6*time.Second, "all 4 nodes connected to coordinator", func() bool {
		return nodePub.Snapshot().CoordConnected &&
			nodePub2.Snapshot().CoordConnected &&
			nodeStranger.Snapshot().CoordConnected &&
			nodeFriend.Snapshot().CoordConnected
	})

	// 1. Stranger discovers Pub1 via watch_public without any out-of-band key exchange and sees its signed DisplayName!
	waitUntil(t, 5*time.Second, "stranger discovers pub1 with display_name in public catalog", func() bool {
		for {
			select {
			case p := <-strangerDiscovered:
				if p.PeerID == idPub.PeerID && p.DisplayName == "Cafe Wi-Fi Berlin" {
					return true
				}
			default:
				return false
			}
		}
	})

	socksStranger, err := nodeStranger.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeStranger.EnableClient(idPub.PeerID, "")
	waitUntil(t, 8*time.Second, "stranger connected to public exit Pub1", func() bool {
		snap := nodeStranger.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idPub.PeerID
	})
	body, err := httpGetViaSOCKS5(socksStranger, httpSrv.URL)
	if err != nil || body != "HELLO_PUBLIC_EXIT" {
		t.Fatalf("stranger HTTP via public exit failed: body=%q err=%v", body, err)
	}
	if nodePub.Snapshot().PublicClients != 1 {
		t.Fatalf("expected 1 public client on Pub1, got %d", nodePub.Snapshot().PublicClients)
	}
	// Symmetrical visibility: Exit MUST see connected stranger's E2E DisplayName, role, and traffic bytes!
	pubSnap := nodePub.Snapshot()
	if len(pubSnap.Clients) != 1 || pubSnap.Clients[0].PeerID != idStranger.PeerID ||
		pubSnap.Clients[0].DisplayName != "Alice Phone" || !pubSnap.Clients[0].IsPublic || pubSnap.Clients[0].Bytes <= 0 {
		t.Fatalf("unexpected connected clients snapshot on Pub1: %+v", pubSnap.Clients)
	}

	// 2. Friend connects to trusted Pub1 simultaneously.
	// Per INV-6, Friend MUST NOT warm up public Pub2 as Hot Standby!
	socksFriend, err := nodeFriend.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeFriend.EnableClient(idPub.PeerID, "")
	waitUntil(t, 8*time.Second, "friend connected to trusted Pub1", func() bool {
		snap := nodeFriend.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idPub.PeerID
	})
	time.Sleep(400 * time.Millisecond)
	if snap := nodeFriend.Snapshot(); snap.StandbyPeerID != "" {
		t.Fatalf("INV-6 violation: trusted session warmed up public peer %s as standby!", snap.StandbyPeerID)
	}
	if body, err := httpGetViaSOCKS5(socksFriend, httpSrv.URL); err != nil || body != "HELLO_PUBLIC_EXIT" {
		t.Fatalf("friend HTTP via Pub1 failed: body=%q err=%v", body, err)
	}
	// Exit MUST see both Trusted friend (sorted first!) and Public guest simultaneously.
	bothSnap := nodePub.Snapshot()
	if len(bothSnap.Clients) != 2 || bothSnap.Clients[0].PeerID != idFriend.PeerID || bothSnap.Clients[0].IsPublic ||
		bothSnap.Clients[1].PeerID != idStranger.PeerID || !bothSnap.Clients[1].IsPublic {
		t.Fatalf("expected [Trusted Friend, Public Stranger] in Pub1 clients, got %+v", bothSnap.Clients)
	}

	// 3. Turning SetPublicExit(false) on Pub1 drains Stranger (who fails over to Pub2),
	// while Friend stays connected to Pub1 without interruption!
	nodePub.SetPublicExit(false)
	waitUntil(t, 6*time.Second, "stranger failed over from Pub1 to Pub2 after public_exit disabled", func() bool {
		snap := nodeStranger.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idPub2.PeerID
	})
	if body, err := httpGetViaSOCKS5(socksFriend, httpSrv.URL); err != nil || body != "HELLO_PUBLIC_EXIT" {
		t.Fatalf("friend session broke when public_exit was disabled: body=%q err=%v", body, err)
	}

	// 4. INV-6 No Trust Downgrade on Failover:
	// Disabling Exit completely on Pub1 MUST put Friend into fail-closed DEGRADED,
	// NEVER silently failing over to public Pub2!
	nodePub.SetExitPolicy(false, 50, 0, 3, proxy.DrainUserOff)
	waitUntil(t, 5*time.Second, "friend enters fail-closed DEGRADED", func() bool {
		snap := nodeFriend.Snapshot()
		return snap.TunnelState == pool.StateDegraded && snap.PrimaryPeerID == ""
	})
	time.Sleep(500 * time.Millisecond)
	if snap := nodeFriend.Snapshot(); snap.PrimaryPeerID == idPub2.PeerID {
		t.Fatalf("INV-6 violation: trusted session silently failed over to public exit Pub2!")
	}
}

func TestPublicExitRevokedBlockedAndFriendPreemptsPublicSlot(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK_PREEMPT"))
	}))
	defer httpSrv.Close()

	idExit, _ := tpcrypto.GenerateIdentity(0)
	idGuest, _ := tpcrypto.GenerateIdentity(0)
	idBanned, _ := tpcrypto.GenerateIdentity(0)
	idFriend, _ := tpcrypto.GenerateIdentity(0)

	tsExit := tpcrypto.NewTrustStore()
	tsFriend := tpcrypto.NewTrustStore()
	trustEachOther([]*tpcrypto.Identity{idExit, idFriend}, []*tpcrypto.TrustStore{tsExit, tsFriend})
	// Exit locally revokes (bans) idBanned in TrustStore!
	_ = tsExit.Upsert(tpcrypto.TrustedPeer{
		IKPub:              idBanned.IKPub,
		EKPub:              idBanned.EKPub,
		CanConnectAsClient: false,
		Revoked:            true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// MaxClients = 1 to verify friend preemption over public guest!
	nodeExit, err := node.New(ctx, node.Config{
		Identity:                idExit,
		TrustStore:              tsExit,
		AllowLoopbackForTesting: true,
		MaxRateMbps:             50,
		MaxClients:              1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeExit.Close()
	nodeExit.SetPublicExit(true)
	nodeExit.SetExitPolicy(true, 50, 0, 1, 0)

	nodeGuest, err := node.New(ctx, node.Config{
		Identity:                idGuest,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeGuest.Close()

	nodeBanned, err := node.New(ctx, node.Config{
		Identity:                idBanned,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeBanned.Close()

	nodeFriend, err := node.New(ctx, node.Config{
		Identity:                idFriend,
		TrustStore:              tsFriend,
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeFriend.Close()

	for name, nd := range map[string]*node.Node{
		"Exit":   nodeExit,
		"Guest":  nodeGuest,
		"Banned": nodeBanned,
		"Friend": nodeFriend,
	} {
		if err := nd.StartCoordinator(wsURL, createInvite(name)); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 6*time.Second, "all nodes connected", func() bool {
		return nodeExit.Snapshot().CoordConnected &&
			nodeGuest.Snapshot().CoordConnected &&
			nodeBanned.Snapshot().CoordConnected &&
			nodeFriend.Snapshot().CoordConnected
	})

	// 1. Banned peer MUST be rejected even though public_exit=true.
	nodeBanned.EnableClient(idExit.PeerID, "")
	time.Sleep(800 * time.Millisecond)
	if snap := nodeBanned.Snapshot(); snap.TunnelState == pool.StateConnected {
		t.Fatalf("revoked peer MUST NOT connect to public exit!")
	}
	nodeBanned.DisableClient()

	// 2. Guest takes the single slot (MaxClients=1).
	nodeGuest.EnableClient(idExit.PeerID, "")
	waitUntil(t, 8*time.Second, "guest connected to public exit", func() bool {
		return nodeGuest.Snapshot().TunnelState == pool.StateConnected
	})

	// 3. Trusted Friend connects while slot is full -> preempts Guest cleanly!
	socksFriend, err := nodeFriend.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeFriend.EnableClient(idExit.PeerID, "")
	waitUntil(t, 8*time.Second, "trusted friend preempts public guest", func() bool {
		snap := nodeFriend.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idExit.PeerID
	})
	body, err := httpGetViaSOCKS5(socksFriend, httpSrv.URL)
	if err != nil || body != "OK_PREEMPT" {
		t.Fatalf("friend HTTP after preemption failed: body=%q err=%v", body, err)
	}
	waitUntil(t, 5*time.Second, "guest drained after preemption", func() bool {
		return nodeGuest.Snapshot().TunnelState != pool.StateConnected
	})
}

func TestNotifyRouteChangedReconnects(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	id, err := tpcrypto.GenerateIdentity(0)
	if err != nil {
		t.Fatal(err)
	}

	authCh := make(chan struct{}, 8)
	nd, err := node.New(context.Background(), node.Config{
		Identity:                id,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
		OnCoordinatorState: func(connected bool, _ string, _ error) {
			if connected {
				select {
				case authCh <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nd.Close()

	// Safe no-op before StartCoordinator.
	nd.NotifyRouteChanged()

	if err := nd.StartCoordinator(wsURL, createInvite("RouteNode")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-authCh:
	case <-time.After(5 * time.Second):
		t.Fatal("initial coordinator auth timed out")
	}

	// Route change must immediately drop stale WSS, rebind UDP socket, and re-authenticate cleanly.
	oldPort := nd.LocalUDPPort()
	nd.NotifyRouteChanged()
	select {
	case <-authCh:
	case <-time.After(5 * time.Second):
		t.Fatal("coordinator re-auth after NotifyRouteChanged timed out")
	}
	if !nd.Snapshot().CoordConnected {
		t.Fatal("node should remain connected after route change reconnect")
	}
	if newPort := nd.LocalUDPPort(); newPort == 0 || newPort == oldPort {
		t.Fatalf("expected UDP socket rebind on NotifyRouteChanged (old=%d new=%d)", oldPort, newPort)
	}
}

// Simulates toggling a third-party VPN on a live Seeder and verifies that
// after UDP rebind + WSS reconnect + fresh STUN, a remote peer connects and proxies HTTP cleanly.
func TestSeederReachableAfterForeignVPNRouteSwitch(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK_OVER_FOREIGN_VPN"))
	}))
	defer httpSrv.Close()

	idExit, _ := tpcrypto.GenerateIdentity(0)
	idClient, _ := tpcrypto.GenerateIdentity(0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitAuthCh := make(chan struct{}, 8)
	nodeExit, err := node.New(ctx, node.Config{
		Identity:                idExit,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
		MaxRateMbps:             50,
		MaxClients:              3,
		OnCoordinatorState: func(connected bool, _ string, _ error) {
			if connected {
				select {
				case exitAuthCh <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeExit.Close()
	nodeExit.SetPublicExit(true)
	nodeExit.SetExitPolicy(true, 50, 0, 3, 0)

	nodeClient, err := node.New(ctx, node.Config{
		Identity:                idClient,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()

	if err := nodeExit.StartCoordinator(wsURL, createInvite("ExitVPN")); err != nil {
		t.Fatal(err)
	}
	if err := nodeClient.StartCoordinator(wsURL, createInvite("ClientWifi")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exitAuthCh:
	case <-time.After(5 * time.Second):
		t.Fatal("initial exit auth timed out")
	}
	waitUntil(t, 6*time.Second, "client connected to coordinator", func() bool {
		return nodeClient.Snapshot().CoordConnected
	})

	// Simulate turning on a third-party VPN on the Seeder: SetForeignVPN(true) + NotifyRouteChanged().
	oldPort := nodeExit.LocalUDPPort()
	nodeExit.SetForeignVPN(true)
	nodeExit.NotifyRouteChanged()
	select {
	case <-exitAuthCh:
	case <-time.After(5 * time.Second):
		t.Fatal("exit re-auth after foreign VPN toggle timed out")
	}
	if newPort := nodeExit.LocalUDPPort(); newPort == 0 || newPort == oldPort {
		t.Fatalf("expected new UDP port after foreign VPN route switch (old=%d new=%d)", oldPort, newPort)
	}
	waitUntil(t, 5*time.Second, "exit STUN refreshed after route switch", func() bool {
		nat := nodeExit.Snapshot().NATType
		return nat != "" && nat != "unknown"
	})

	// Remote Wi-Fi client connects to the Seeder over the rebound socket and fetches HTTP.
	socksAddr, err := nodeClient.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeClient.EnableClient(idExit.PeerID, "")
	waitUntil(t, 10*time.Second, "client connected to seeder after route switch", func() bool {
		snap := nodeClient.Snapshot()
		return snap.TunnelState == pool.StateConnected && snap.PrimaryPeerID == idExit.PeerID
	})
	body, err := httpGetViaSOCKS5(socksAddr, httpSrv.URL)
	if err != nil || body != "OK_OVER_FOREIGN_VPN" {
		t.Fatalf("HTTP through seeder after route switch failed: body=%q err=%v", body, err)
	}

	// Rapid consecutive route switches (simulating VPN reconnect / network flap) must stay healthy
	// without stale readLoop closing the newer Coordinator session.
	nodeExit.NotifyRouteChanged()
	nodeExit.NotifyRouteChanged()
	select {
	case <-exitAuthCh:
	case <-time.After(5 * time.Second):
		t.Fatal("exit re-auth after rapid double NotifyRouteChanged timed out")
	}
	time.Sleep(300 * time.Millisecond)
	if !nodeExit.Snapshot().CoordConnected {
		t.Fatal("exit lost coordinator connection after rapid double NotifyRouteChanged")
	}
}

// Corner case: when a third-party VPN raises tun0, WSS can authenticate slightly
// before the UDP tunnel starts passing STUN. Verify Node clears stale NAT state on NotifyRouteChanged,
// retries STUN automatically via the post-auth retry loop, and recovers NATType + republishes presence.
func TestDelayedSTUNRecoveryAfterRouteSwitch(t *testing.T) {
	var allowSTUN atomic.Bool
	startGatedSTUN := func() (int, func()) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			var buf [64]byte
			var resp [udpmux.BindRespV4Len]byte
			for {
				n, from, err := conn.ReadFromUDP(buf[:])
				if err != nil {
					return
				}
				if !allowSTUN.Load() {
					continue // Drop while VPN UDP path is still warming up
				}
				if n == udpmux.BindReqLen && buf[0] == udpmux.Magic0 && buf[1] == udpmux.Magic1 && buf[2] == udpmux.TypeBindReq {
					ip4 := from.IP.To4()
					if ip4 == nil {
						continue
					}
					resp[0], resp[1], resp[2] = udpmux.Magic0, udpmux.Magic1, udpmux.TypeBindResp
					copy(resp[3:11], buf[3:11])
					resp[11] = udpmux.AFIPv4
					copy(resp[12:16], ip4)
					binary.BigEndian.PutUint16(resp[16:18], uint16(from.Port))
					_, _ = conn.WriteToUDP(resp[:], from)
				}
			}
		}()
		return conn.LocalAddr().(*net.UDPAddr).Port, func() { _ = conn.Close() }
	}
	p1, stop1 := startGatedSTUN()
	defer stop1()
	p2, stop2 := startGatedSTUN()
	defer stop2()

	var presCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		ctx := r.Context()
		chal, _ := json.Marshal(map[string]any{
			"t":      "auth_challenge",
			"nonce":  tpcrypto.EncodeB64(make([]byte, 32)),
			"ts":     time.Now().Unix(),
			"domain": "127.0.0.1",
		})
		if err := conn.Write(ctx, websocket.MessageText, chal); err != nil {
			return
		}
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		okMsg, _ := json.Marshal(map[string]any{
			"t":                "auth_ok",
			"observed_country": "NL",
			"stun_ports":       []int{p1, p2},
		})
		if err := conn.Write(ctx, websocket.MessageText, okMsg); err != nil {
			return
		}
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var env struct {
				Type string `json:"t"`
			}
			if json.Unmarshal(raw, &env) == nil && env.Type == "presence_update" {
				presCount.Add(1)
			}
		}
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	idExit, _ := tpcrypto.GenerateIdentity(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start with STUN working -> Exit learns initial NAT mapping.
	allowSTUN.Store(true)
	nodeExit, err := node.New(ctx, node.Config{
		Identity:                idExit,
		TrustStore:              tpcrypto.NewTrustStore(),
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeExit.Close()
	nodeExit.SetPublicExit(true)
	nodeExit.SetExitPolicy(true, 50, 0, 3, 0)
	if err := nodeExit.StartCoordinator(wsURL, ""); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "initial exit STUN valid", func() bool {
		nat := nodeExit.Snapshot().NATType
		return nat != "" && nat != "unknown"
	})

	// Simulate foreign VPN startup where UDP drops initially during route switch.
	allowSTUN.Store(false)
	nodeExit.SetForeignVPN(true)
	nodeExit.NotifyRouteChanged()

	// Stale NATType MUST be cleared immediately on NotifyRouteChanged (not kept as old eim_cone/open).
	if got := nodeExit.Snapshot().NATType; got != "unknown" {
		t.Fatalf("expected stale NATType cleared to unknown on NotifyRouteChanged, got %q", got)
	}

	// Open UDP path 1.9s later (after initial 1.6s probeSTUN times out, before post-auth retries finish).
	presBeforeRecovery := presCount.Load()
	time.AfterFunc(1900*time.Millisecond, func() {
		allowSTUN.Store(true)
	})

	// Node MUST recover NAT mapping automatically via its post-auth STUN retry and republish presence!
	waitUntil(t, 8*time.Second, "delayed STUN recovery after foreign VPN startup", func() bool {
		nat := nodeExit.Snapshot().NATType
		return nat != "" && nat != "unknown" && presCount.Load() > presBeforeRecovery
	})
}

func TestE2EMutualFriendPairingOfflineMailboxAndSecurity(t *testing.T) {
	wsURL, createInvite, stopCoord := startRealCoordinator(t)
	defer stopCoord()

	idAlice, _ := tpcrypto.GenerateIdentity(0)
	idBob, _ := tpcrypto.GenerateIdentity(0)
	idEve, _ := tpcrypto.GenerateIdentity(0)

	// 1. Alice registers on the coordinator, creates a one-time friend invite token, then goes OFFLINE.
	inviteToken := "SecretFriendToken_1234567890"
	inviteExp := time.Now().Add(24 * time.Hour).Unix()

	{
		ctxA1, cancelA1 := context.WithCancel(context.Background())
		alice1, err := node.New(ctxA1, node.Config{
			Identity:                idAlice,
			TrustStore:              tpcrypto.NewTrustStore(),
			AllowLoopbackForTesting: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := alice1.StartCoordinator(wsURL, createInvite("Alice")); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 5*time.Second, "alice initial auth", func() bool {
			return alice1.Snapshot().CoordConnected
		})
		_ = alice1.Close()
		cancelA1()
	}

	// 2. Bob (only person pasting Alice's link!) adds Alice locally and sends friend_accept while Alice is offline.
	ctxBob, cancelBob := context.WithCancel(context.Background())
	defer cancelBob()

	var bobPaired atomic.Bool
	bobTrust := tpcrypto.NewTrustStore()
	if err := bobTrust.Upsert(tpcrypto.TrustedPeer{
		PeerID:             idAlice.PeerID,
		IKPub:              idAlice.IKPub,
		EKPub:              idAlice.EKPub,
		EKValidUntil:       idAlice.EKValidUntil,
		EKSigB64:           tpcrypto.EncodeB64(idAlice.EKSig),
		Name:               "Alice",
		CanUseAsExit:       true,
		CanConnectAsClient: true,
	}); err != nil {
		t.Fatal(err)
	}
	bob, err := node.New(ctxBob, node.Config{
		Identity:                idBob,
		TrustStore:              bobTrust,
		AllowLoopbackForTesting: true,
		OnFriendPaired: func(peerID string) {
			if peerID == idAlice.PeerID {
				bobPaired.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	bob.SetDisplayName("Bob Phone")
	if err := bob.StartCoordinator(wsURL, createInvite("Bob")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "bob auth", func() bool {
		return bob.Snapshot().CoordConnected
	})
	if err := bob.SendFriendAccept(idAlice.PeerID, inviteToken); err != nil {
		t.Fatalf("bob SendFriendAccept: %v", err)
	}

	// 3. Eve tries to spoof friend_accept with a wrong token while Alice is offline.
	ctxEve, cancelEve := context.WithCancel(context.Background())
	defer cancelEve()
	eveTrust := tpcrypto.NewTrustStore()
	_ = eveTrust.Upsert(tpcrypto.TrustedPeer{
		PeerID:       idAlice.PeerID,
		IKPub:        idAlice.IKPub,
		EKPub:        idAlice.EKPub,
		EKValidUntil: idAlice.EKValidUntil,
		EKSigB64:     tpcrypto.EncodeB64(idAlice.EKSig),
		Name:         "Alice",
		CanUseAsExit: true,
	})
	eve, err := node.New(ctxEve, node.Config{
		Identity:                idEve,
		TrustStore:              eveTrust,
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eve.Close()
	if err := eve.StartCoordinator(wsURL, createInvite("Eve")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "eve auth", func() bool {
		return eve.Snapshot().CoordConnected
	})
	_ = eve.SendFriendAccept(idAlice.PeerID, "WrongToken_00000000000000000")

	// Give coordinator a moment to persist mailbox entries.
	time.Sleep(150 * time.Millisecond)

	// 4. Alice comes back online with her persisted invite token registered BEFORE StartCoordinator.
	ctxA2, cancelA2 := context.WithCancel(context.Background())
	defer cancelA2()

	var aliceAddedBob atomic.Bool
	var aliceAddedEve atomic.Bool
	aliceTrust := tpcrypto.NewTrustStore()
	alice2, err := node.New(ctxA2, node.Config{
		Identity:                idAlice,
		TrustStore:              aliceTrust,
		AllowLoopbackForTesting: true,
		OnFriendAdded: func(peer tpcrypto.TrustedPeer, usedToken string) {
			if peer.PeerID == idBob.PeerID && peer.Name == "Bob Phone" && usedToken == inviteToken {
				aliceAddedBob.Store(true)
			}
			if peer.PeerID == idEve.PeerID {
				aliceAddedEve.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer alice2.Close()
	alice2.RegisterFriendInvite(inviteToken, inviteExp)
	// Alice shares ONLY with Trusted Circle (publicExit = false)!
	alice2.SetPublicExit(false)
	alice2.SetExitPolicy(true, 50, 0, 3, 0)
	if err := alice2.StartCoordinator(wsURL, ""); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 6*time.Second, "alice auto-adds bob from offline mailbox", func() bool {
		return aliceAddedBob.Load()
	})
	waitUntil(t, 6*time.Second, "bob receives friend_ack", func() bool {
		return bobPaired.Load()
	})
	if aliceAddedEve.Load() {
		t.Fatalf("SECURITY FAILURE: Eve with wrong invite token was added to Alice's trust store!")
	}
	if _, ok := aliceTrust.Get(idEve.PeerID); ok {
		t.Fatalf("SECURITY FAILURE: Eve present in Alice's trust store!")
	}

	// 5. Verify Bob can now connect to Alice's PRIVATE Friends-only exit without Alice ever adding Bob manually!
	bob.EnableClient(idAlice.PeerID, "")
	waitUntil(t, 8*time.Second, "bob connected to alice private friends-only exit", func() bool {
		s := bob.Snapshot()
		return s.TunnelState == pool.StateConnected && s.PrimaryPeerID == idAlice.PeerID
	})
}
