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
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/node"
	"telepat/core/pkg/pool"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/signal"
)

// ScenarioResult captures objective reconnection & streaming continuity metrics for comparison across iterations.
type ScenarioResult struct {
	Name                string  `json:"name"`
	UDPDeliveryPct      float64 `json:"udp_delivery_pct"`
	UDPMaxGapMS         int64   `json:"udp_max_gap_ms"`
	ChunkSuccessPct     float64 `json:"chunk_success_pct"`
	ChunkMaxGapMS       int64   `json:"chunk_max_gap_ms"`
	ChunkP95MS          int64   `json:"chunk_p95_ms"`
	LongTCPSurvived     bool    `json:"long_tcp_survived"`
	LongTCPMaxGapMS     int64   `json:"long_tcp_max_gap_ms"`
	DNSSuccessPct       float64 `json:"dns_success_pct"`
	StuckDegraded       bool    `json:"stuck_degraded"`
	RecoveryMS          int64   `json:"recovery_ms"`
	FinalPrimary        string  `json:"final_primary"`
	CountryOrderOK      bool    `json:"country_order_ok"`
	PrimaryTransitions  int     `json:"primary_transitions"`
	PeerTimeline        string  `json:"peer_timeline"`
}

type chaosCoord struct {
	tcpAddr      string
	createInvite func(label string) string
	stop         func()
}

func startChaosCoordinator(t *testing.T, countryIPs map[string]string) *chaosCoord {
	t.Helper()
	coordDir, err := filepath.Abs("../../../coordinator")
	if err != nil {
		t.Fatalf("abs coordinator dir: %v", err)
	}
	tmpDir, err := os.MkdirTemp("/tmp", "tp-chaos-*")
	if err != nil {
		t.Fatalf("tmp dir: %v", err)
	}
	binPath := filepath.Join(tmpDir, "telepat-coord")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/telepat-coord")
	buildCmd.Dir = coordDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build coordinator: %v\n%s", err, out)
	}

	mmdbPath := filepath.Join(tmpDir, "test-country.mmdb")
	if err := writeTestCountryMMDB(mmdbPath, countryIPs); err != nil {
		t.Fatalf("write test mmdb: %v", err)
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
		"TELEPAT_GEOIP_DB="+mmdbPath,
		"TELEPAT_TRUSTED_PROXIES=127.0.0.1/32",
		"TELEPAT_OPEN_REGISTRATION=true",
	)
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start coordinator: %v", err)
	}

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
		t.Fatalf("coordinator failed to start:\n%s", logBuf.String())
	}

	return &chaosCoord{
		tcpAddr: fmt.Sprintf("127.0.0.1:%d", httpPort),
		createInvite: func(string) string { return "" },
		stop: func() {
			cancel()
			_ = cmd.Wait()
			if t.Failed() {
				t.Logf("coordinator logs:\n%s", logBuf.String())
			}
			_ = os.RemoveAll(tmpDir)
		},
	}
}

type chaosServices struct {
	httpAddr netip.AddrPort
	tcpAddr  netip.AddrPort
	udpAddr  netip.AddrPort
	dnsAddr  string
	closeFn  func()
}

func startChaosServices(t *testing.T) *chaosServices {
	t.Helper()
	payload16K := bytes.Repeat([]byte("S"), 16*1024)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload16K)
	}))
	httpHostPort := strings.TrimPrefix(httpSrv.URL, "http://")
	httpAP := netip.MustParseAddrPort(httpHostPort)

	// Continuous TCP echo server for long-lived stream test.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpAP := netip.MustParseAddrPort(tcpLn.Addr().String())

	// UDP echo server for continuous 50ms VoIP/QUIC-like stream.
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(buf[:n], from)
		}
	}()
	udpAP := netip.MustParseAddrPort(udpConn.LocalAddr().String())

	// Mock DNS responder.
	dnsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := dnsConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			if len(resp) >= 4 {
				resp[2] = 0x81
				resp[3] = 0x80
			}
			_, _ = dnsConn.WriteToUDP(resp, from)
		}
	}()

	return &chaosServices{
		httpAddr: httpAP,
		tcpAddr:  tcpAP,
		udpAddr:  udpAP,
		dnsAddr:  dnsConn.LocalAddr().String(),
		closeFn: func() {
			httpSrv.Close()
			_ = tcpLn.Close()
			_ = udpConn.Close()
			_ = dnsConn.Close()
		},
	}
}

type chaosPeer struct {
	label   string
	country string
	id      *tpcrypto.Identity
	link    *NetEmNode
	node    *node.Node
}

type chaosCluster struct {
	t        *testing.T
	ctx      context.Context
	cancel   context.CancelFunc
	coord    *chaosCoord
	services *chaosServices
	leecher  *chaosPeer
	seeders  map[string]*chaosPeer
	idToName map[string]string

	udpRecvCh chan uint32

	pubMu         sync.Mutex
	knownPubPeers map[string]bool

	tlMu        sync.Mutex
	timeline    []string
	lastPrimary string
	transitions int
}

func newChaosCluster(t *testing.T, seederSpecs []struct{ name, country, fakeIP string }, profile NetEmProfile) *chaosCluster {
	t.Helper()
	countryIPs := map[string]string{
		"198.51.100.1": "DE",
		"198.51.101.1": "DE",
		"198.51.102.1": "NL",
		"198.51.103.1": "US",
		"203.0.113.1":  "RU",
	}
	coord := startChaosCoordinator(t, countryIPs)
	svcs := startChaosServices(t)
	ctx, cancel := context.WithCancel(context.Background())

	cl := &chaosCluster{
		t:             t,
		ctx:           ctx,
		cancel:        cancel,
		coord:         coord,
		services:      svcs,
		seeders:       make(map[string]*chaosPeer),
		idToName:      make(map[string]string),
		udpRecvCh:     make(chan uint32, 4096),
		knownPubPeers: make(map[string]bool),
	}

	// Create seeders (public exits so country-priority failover across DE/NL/US is exercised).
	for i, sp := range seederSpecs {
		id, err := tpcrypto.GenerateIdentity(0)
		if err != nil {
			t.Fatal(err)
		}
		link, err := newNetEmNode(sp.name, sp.fakeIP, coord.tcpAddr, int64(1000+i), profile)
		if err != nil {
			t.Fatal(err)
		}
		nd, err := node.New(ctx, node.Config{
			Identity:                id,
			TrustStore:              tpcrypto.NewTrustStore(),
			PacketConnFactory:       link.PacketConnFactory(),
			AllowLoopbackForTesting: true,
			LocalDNSServer:          svcs.dnsAddr,
			MaxRateMbps:             50,
			MaxClients:              5,
		})
		if err != nil {
			t.Fatal(err)
		}
		nd.SetDisplayName(sp.name)
		nd.SetPublicExit(true)
		nd.SetExitPolicy(true, 50, 0, 5, 0)
		if err := nd.StartCoordinator(link.WSURL(), ""); err != nil {
			t.Fatal(err)
		}
		cl.seeders[sp.name] = &chaosPeer{label: sp.name, country: sp.country, id: id, link: link, node: nd}
		cl.idToName[id.PeerID] = sp.name
	}

	// Create leecher (country RU).
	idL, err := tpcrypto.GenerateIdentity(0)
	if err != nil {
		t.Fatal(err)
	}
	linkL, err := newNetEmNode("Leecher", "203.0.113.1", coord.tcpAddr, 42, profile)
	if err != nil {
		t.Fatal(err)
	}
	nodeL, err := node.New(ctx, node.Config{
		Identity:                idL,
		TrustStore:              tpcrypto.NewTrustStore(),
		PacketConnFactory:       linkL.PacketConnFactory(),
		AllowLoopbackForTesting: true,
		LocalDNSServer:          svcs.dnsAddr,
		MaxRateMbps:             50,
		OnTunnelState: func(state, primaryID, standbyID string, rttMS int, detail string) {
			cl.recordTransition(state, primaryID)
		},
		OnPublicRoster: func(peers []signal.PeerPresence) {
			cl.pubMu.Lock()
			for _, p := range peers {
				cl.knownPubPeers[p.PeerID] = true
			}
			cl.pubMu.Unlock()
		},
		OnPublicPeerOnline: func(p signal.PeerPresence) {
			cl.pubMu.Lock()
			cl.knownPubPeers[p.PeerID] = true
			cl.pubMu.Unlock()
		},
		OnUDPDatagram: func(flowID uint32, _ proxy.TargetAddr, payload []byte) {
			if flowID == 777 && len(payload) >= 4 {
				seq := binary.BigEndian.Uint32(payload[:4])
				select {
				case cl.udpRecvCh <- seq:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeL.StartCoordinator(linkL.WSURL(), ""); err != nil {
		t.Fatal(err)
	}
	cl.leecher = &chaosPeer{label: "Leecher", country: "RU", id: idL, link: linkL, node: nodeL}

	// Wait until Coordinator connected, countries verified, AND Leecher discovered all seeders.
	waitUntil(t, 10*time.Second, "all chaos nodes connected and discovered", func() bool {
		if snap := cl.leecher.node.Snapshot(); !snap.CoordConnected || snap.Country != "RU" {
			return false
		}
		cl.pubMu.Lock()
		defer cl.pubMu.Unlock()
		for _, sp := range cl.seeders {
			snap := sp.node.Snapshot()
			if !snap.CoordConnected || snap.Country != sp.country {
				return false
			}
			if !cl.knownPubPeers[sp.id.PeerID] {
				return false
			}
		}
		return true
	})

	return cl
}

func (cl *chaosCluster) resetTimeline() {
	snap := cl.leecher.node.Snapshot()
	cur := cl.nameOf(snap.PrimaryPeerID)
	cl.tlMu.Lock()
	cl.lastPrimary = cur
	cl.transitions = 0
	cl.timeline = nil
	if cur != "" {
		cl.timeline = []string{cur}
	}
	cl.tlMu.Unlock()
}

func (cl *chaosCluster) recordTransition(state, primaryID string) {
	label := cl.nameOf(primaryID)
	cl.tlMu.Lock()
	defer cl.tlMu.Unlock()
	if state == pool.StateConnected && label != "" && label != cl.lastPrimary {
		if cl.lastPrimary != "" {
			cl.transitions++
		}
		cl.lastPrimary = label
		cl.timeline = append(cl.timeline, label)
	} else if state == pool.StateDegraded {
		cl.lastPrimary = ""
		if len(cl.timeline) == 0 || cl.timeline[len(cl.timeline)-1] != "DEGRADED" {
			cl.timeline = append(cl.timeline, "DEGRADED")
		}
	}
}

func (cl *chaosCluster) nameOf(peerID string) string {
	if peerID == "" {
		return ""
	}
	if name, ok := cl.idToName[peerID]; ok {
		return name
	}
	if len(peerID) > 8 {
		return peerID[:8]
	}
	return peerID
}

func (cl *chaosCluster) close() {
	cl.leecher.node.Close()
	cl.leecher.link.Close()
	for _, s := range cl.seeders {
		s.node.Close()
		s.link.Close()
	}
	cl.cancel()
	cl.services.closeFn()
	cl.coord.stop()
}

// workloadMonitor runs streaming HLS-chunk TCP, long-lived TCP, 50ms UDP, and 500ms DNS in parallel.
type workloadMonitor struct {
	cl     *chaosCluster
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// UDP metrics
	udpSent    atomic.Int64
	udpRecv    atomic.Int64
	udpMaxGap  atomic.Int64 // nanoseconds

	// Chunk TCP (HLS/DASH video analogue)
	chunkTotal  atomic.Int64
	chunkOK     atomic.Int64
	chunkMaxGap atomic.Int64 // nanoseconds
	chunkLatMu  sync.Mutex
	chunkLats   []time.Duration

	// Long-lived TCP stream
	longSurvived atomic.Bool
	longMaxGap   atomic.Int64 // nanoseconds

	// DNS
	dnsTotal atomic.Int64
	dnsOK    atomic.Int64
}

func startWorkload(cl *chaosCluster) *workloadMonitor {
	ctx, cancel := context.WithCancel(cl.ctx)
	wm := &workloadMonitor{cl: cl, ctx: ctx, cancel: cancel}
	wm.longSurvived.Store(true)

	// Drain any stale UDP packets.
	for len(cl.udpRecvCh) > 0 {
		<-cl.udpRecvCh
	}

	// 1. Continuous UDP stream (50ms pacing, VoIP / QUIC-in-VPN analogue).
	wm.wg.Add(2)
	go func() {
		defer wm.wg.Done()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		dst := proxy.TargetAddr{IP: cl.services.udpAddr.Addr(), Port: cl.services.udpAddr.Port()}
		var seq uint32
		buf := make([]byte, 64)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				seq++
				binary.BigEndian.PutUint32(buf[:4], seq)
				wm.udpSent.Add(1)
				_ = cl.leecher.node.Pool().SendUDP(777, dst, buf)
			}
		}
	}()
	go func() {
		defer wm.wg.Done()
		lastRecv := time.Now()
		for {
			select {
			case <-ctx.Done():
				gap := time.Since(lastRecv).Nanoseconds()
				updateMax(&wm.udpMaxGap, gap)
				return
			case <-cl.udpRecvCh:
				now := time.Now()
				gap := now.Sub(lastRecv).Nanoseconds()
				updateMax(&wm.udpMaxGap, gap)
				lastRecv = now
				wm.udpRecv.Add(1)
			}
		}
	}()

	// 2. Streaming HLS-like TCP chunks (16KB HTTP GET every 350ms).
	wm.wg.Add(1)
	go func() {
		defer wm.wg.Done()
		ticker := time.NewTicker(350 * time.Millisecond)
		defer ticker.Stop()
		dst := proxy.TargetAddr{IP: cl.services.httpAddr.Addr(), Port: cl.services.httpAddr.Port()}
		req := []byte("GET /chunk HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		lastOK := time.Now()
		for {
			select {
			case <-ctx.Done():
				updateMax(&wm.chunkMaxGap, time.Since(lastOK).Nanoseconds())
				return
			case <-ticker.C:
				wm.chunkTotal.Add(1)
				t0 := time.Now()
				cctx, ccancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				st, err := cl.leecher.node.Pool().DialTCP(cctx, dst)
				if err == nil {
					_, wErr := st.Write(req)
					if wErr == nil {
						data, rErr := io.ReadAll(st)
						if rErr == nil && len(data) >= 16*1024 {
							wm.chunkOK.Add(1)
							now := time.Now()
							updateMax(&wm.chunkMaxGap, now.Sub(lastOK).Nanoseconds())
							lastOK = now
							wm.chunkLatMu.Lock()
							wm.chunkLats = append(wm.chunkLats, now.Sub(t0))
							wm.chunkLatMu.Unlock()
						}
					}
					_ = st.Close()
				}
				ccancel()
			}
		}
	}()

	// 3. Long-lived TCP stream (100ms heartbeat echo on a single open TCP connection).
	wm.wg.Add(1)
	go func() {
		defer wm.wg.Done()
		dst := proxy.TargetAddr{IP: cl.services.tcpAddr.Addr(), Port: cl.services.tcpAddr.Port()}
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		st, err := cl.leecher.node.Pool().DialTCP(dctx, dst)
		dcancel()
		if err != nil {
			wm.longSurvived.Store(false)
			return
		}
		defer st.Close()
		var msg [8]byte
		var resp [8]byte
		lastOK := time.Now()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		var seq uint64
		for {
			select {
			case <-ctx.Done():
				updateMax(&wm.longMaxGap, time.Since(lastOK).Nanoseconds())
				return
			case <-ticker.C:
				seq++
				binary.BigEndian.PutUint64(msg[:], seq)
				if _, err := st.Write(msg[:]); err != nil {
					wm.longSurvived.Store(false)
					return
				}
				if _, err := io.ReadFull(st, resp[:]); err != nil {
					wm.longSurvived.Store(false)
					return
				}
				now := time.Now()
				updateMax(&wm.longMaxGap, now.Sub(lastOK).Nanoseconds())
				lastOK = now
			}
		}
	}()

	// 4. Periodic DNS queries (every 500ms, valid RFC 1035 query for example.com).
	wm.wg.Add(1)
	go func() {
		defer wm.wg.Done()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		q := []byte{
			0x00, 0x00, // ID filled per query
			0x01, 0x00, // Standard query, RD=1
			0x00, 0x01, // QDCOUNT=1
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			0x03, 'c', 'o', 'm', 0x00,
			0x00, 0x01, // Type A
			0x00, 0x01, // Class IN
		}
		var id uint16
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				id++
				binary.BigEndian.PutUint16(q[0:2], id)
				wm.dnsTotal.Add(1)
				qctx, qcancel := context.WithTimeout(ctx, 3*time.Second)
				resp, err := cl.leecher.node.Pool().QueryDNS(qctx, q)
				qcancel()
				if err == nil && len(resp) >= 4 && binary.BigEndian.Uint16(resp[0:2]) == id {
					wm.dnsOK.Add(1)
				}
			}
		}
	}()

	return wm
}

func (wm *workloadMonitor) stop() {
	wm.cancel()
	wm.wg.Wait()
}

func (wm *workloadMonitor) fillResult(r *ScenarioResult) {
	if s := wm.udpSent.Load(); s > 0 {
		r.UDPDeliveryPct = float64(wm.udpRecv.Load()) * 100.0 / float64(s)
	}
	r.UDPMaxGapMS = wm.udpMaxGap.Load() / int64(time.Millisecond)
	if c := wm.chunkTotal.Load(); c > 0 {
		r.ChunkSuccessPct = float64(wm.chunkOK.Load()) * 100.0 / float64(c)
	}
	r.ChunkMaxGapMS = wm.chunkMaxGap.Load() / int64(time.Millisecond)
	wm.chunkLatMu.Lock()
	lats := append([]time.Duration(nil), wm.chunkLats...)
	wm.chunkLatMu.Unlock()
	if len(lats) > 0 {
		sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
		idx := int(float64(len(lats)-1) * 0.95)
		r.ChunkP95MS = lats[idx].Milliseconds()
	}
	r.LongTCPSurvived = wm.longSurvived.Load()
	r.LongTCPMaxGapMS = wm.longMaxGap.Load() / int64(time.Millisecond)
	if d := wm.dnsTotal.Load(); d > 0 {
		r.DNSSuccessPct = float64(wm.dnsOK.Load()) * 100.0 / float64(d)
	}
}

func updateMax(target *atomic.Int64, val int64) {
	for {
		cur := target.Load()
		if val <= cur {
			return
		}
		if target.CompareAndSwap(cur, val) {
			return
		}
	}
}

func TestChaosReconnectionBenchmark(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping chaos reconnection benchmark in -short mode")
	}

	mobileProfile := NetEmProfile{
		OneWayDelay: 20 * time.Millisecond,
		Jitter:      8 * time.Millisecond,
		LossPct:     1.0,
	}

	allSeeders := []struct{ name, country, fakeIP string }{
		{"DE-1", "DE", "198.51.100.1"},
		{"DE-2", "DE", "198.51.101.1"},
		{"NL-1", "NL", "198.51.102.1"},
		{"US-1", "US", "198.51.103.1"},
	}

	var results []ScenarioResult

	// --- S1: Seeder micro-blink (1.5s blackout on DE-1, then back) ---
	t.Run("S1_SeederMicroBlink_1500ms", func(t *testing.T) {
		cl := newChaosCluster(t, allSeeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=DE-2", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["DE-2"].id.PeerID
		})

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)
		cl.seeders["DE-1"].link.SetBlackout(true)
		time.Sleep(1500 * time.Millisecond)
		cl.seeders["DE-1"].link.SetBlackout(false)
		time.Sleep(5 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S1_SeederMicroBlink_1.5s",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "DE-1" || cl.nameOf(snap.PrimaryPeerID) == "DE-2",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S2: Seeder train hard drop cascade DE-1 -> DE-2 (same country) -> NL-1 (nearest neighbor) ---
	t.Run("S2_SeederHardDropCascade", func(t *testing.T) {
		cl := newChaosCluster(t, allSeeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=DE-2", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["DE-2"].id.PeerID
		})

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)

		// Drop DE-1 hard! Must promote DE-2 (same country DE).
		tDrop1 := time.Now()
		cl.seeders["DE-1"].link.SetBlackout(true)
		var rec1 time.Duration
		de2OK := false
		deadline1 := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline1) {
			s := cl.leecher.node.Snapshot()
			if s.TunnelState == pool.StateConnected && s.PrimaryPeerID == cl.seeders["DE-2"].id.PeerID {
				rec1 = time.Since(tDrop1)
				de2OK = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Wait until NL-1 becomes Hot Standby (nearest neighbor, NOT US-1!).
		deadlineSb := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadlineSb) {
			if cl.leecher.node.Snapshot().StandbyPeerID == cl.seeders["NL-1"].id.PeerID {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Now drop DE-2 hard too! Must promote NL-1 (nearest neighbor).
		tDrop2 := time.Now()
		cl.seeders["DE-2"].link.SetBlackout(true)
		var rec2 time.Duration
		nl1OK := false
		deadline2 := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline2) {
			s := cl.leecher.node.Snapshot()
			if s.TunnelState == pool.StateConnected && s.PrimaryPeerID == cl.seeders["NL-1"].id.PeerID {
				rec2 = time.Since(tDrop2)
				nl1OK = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(2 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		maxRec := rec1
		if rec2 > maxRec {
			maxRec = rec2
		}
		res := ScenarioResult{
			Name:               "S2_HardDrop_DE1->DE2->NL1",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			RecoveryMS:         maxRec.Milliseconds(),
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     de2OK && nl1OK,
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S3: Zombie Standby (Standby DE-2 silently dies 10s before Primary DE-1 dies) ---
	t.Run("S3_ZombieStandby", func(t *testing.T) {
		cl := newChaosCluster(t, allSeeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=DE-2", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["DE-2"].id.PeerID
		})

		// DE-2 silently dies (no FIN/RST). Wait 10s to see if zombie standby gets replaced by NL-1 before DE-1 dies!
		cl.seeders["DE-2"].link.SetBlackout(true)
		time.Sleep(10 * time.Second)

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)
		tDrop := time.Now()
		cl.seeders["DE-1"].link.SetBlackout(true)
		var rec time.Duration
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			s := cl.leecher.node.Snapshot()
			if s.TunnelState == pool.StateConnected && s.PrimaryPeerID == cl.seeders["NL-1"].id.PeerID {
				rec = time.Since(tDrop)
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(2 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S3_ZombieStandby_10s",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			RecoveryMS:         rec.Milliseconds(),
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "NL-1",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S4: Leecher micro-blink (2s total radio blackout on Leecher) ---
	t.Run("S4_LeecherMicroBlink_2s", func(t *testing.T) {
		cl := newChaosCluster(t, allSeeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=DE-2", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["DE-2"].id.PeerID
		})

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)
		cl.leecher.link.SetBlackout(true)
		time.Sleep(2 * time.Second)
		tBack := time.Now()
		udpBefore := wm.udpRecv.Load()
		cl.leecher.link.SetBlackout(false)

		var rec time.Duration = -1
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if wm.udpRecv.Load() > udpBefore {
				rec = time.Since(tBack)
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		time.Sleep(3 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S4_LeecherMicroBlink_2s",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			RecoveryMS:         rec.Milliseconds(),
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "DE-1" || cl.nameOf(snap.PrimaryPeerID) == "DE-2",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S5: Leecher long tunnel (8s total blackout with 1 seeder -> kills Primary into DEGRADED + cooldown!) ---
	t.Run("S5_LeecherLongTunnel_8s", func(t *testing.T) {
		oneSeeder := allSeeders[:1]
		cl := newChaosCluster(t, oneSeeder, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID
		})

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)
		cl.leecher.link.SetBlackout(true)
		time.Sleep(8 * time.Second)
		tBack := time.Now()
		udpBeforeBack := wm.udpRecv.Load()
		cl.leecher.link.SetBlackout(false)

		// Wait up to 15s after radio returns to measure actual data-plane recovery (catches stuck DEGRADED!).
		var rec time.Duration = -1
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if wm.udpRecv.Load() > udpBeforeBack {
				rec = time.Since(tBack)
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(2 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S5_LeecherLongTunnel_8s",
			StuckDegraded:      snap.TunnelState != pool.StateConnected || rec < 0,
			RecoveryMS:         rec.Milliseconds(),
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "DE-1",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S6: Leecher Wi-Fi <-> LTE handoff (NotifyRouteChanged + new UDP port + old WS TCP blackholed) ---
	t.Run("S6_LeecherWiFiToLTE_Rebind", func(t *testing.T) {
		cl := newChaosCluster(t, allSeeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=DE-2", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["DE-2"].id.PeerID
		})

		cl.resetTimeline()
		wm := startWorkload(cl)
		time.Sleep(1 * time.Second)

		// Simulate Wi-Fi -> LTE switch: old Coordinator TCP permanently blackholed,
		// and OS notifies route changed (triggers UDP socket rebind to a brand-new port!).
		tSwitch := time.Now()
		udpBefore := wm.udpRecv.Load()
		cl.leecher.link.BlackholeExistingWS()
		cl.leecher.node.NotifyRouteChanged()

		var rec time.Duration = -1
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if wm.udpRecv.Load() > udpBefore {
				rec = time.Since(tSwitch)
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		time.Sleep(4 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S6_LeecherWiFiToLTE_Rebind",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			RecoveryMS:         rec.Milliseconds(),
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "DE-1" || cl.nameOf(snap.PrimaryPeerID) == "DE-2",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// --- S7: Seeder drops -> failover to NL-1 -> DE-1 returns online & stays stable -> graceful return to DE-1 ---
	t.Run("S7_CountryReturn_NL1_to_DE1", func(t *testing.T) {
		seeders := []struct{ name, country, fakeIP string }{
			{"DE-1", "DE", "198.51.100.1"},
			{"NL-1", "NL", "198.51.102.1"},
			{"US-1", "US", "198.51.103.1"},
		}
		cl := newChaosCluster(t, seeders, mobileProfile)
		defer cl.close()
		cl.leecher.node.EnableClient(cl.seeders["DE-1"].id.PeerID, "DE")
		waitUntil(t, 10*time.Second, "Primary=DE-1 Standby=NL-1", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected &&
				s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID &&
				s.StandbyPeerID == cl.seeders["NL-1"].id.PeerID
		})

		// Drop DE-1 completely (including TCP reset so Coordinator marks it offline cleanly).
		cl.seeders["DE-1"].link.SetBlackout(true)
		cl.seeders["DE-1"].link.ResetExistingWS()
		waitUntil(t, 10*time.Second, "failover to NL-1", func() bool {
			s := cl.leecher.node.Snapshot()
			return s.TunnelState == pool.StateConnected && s.PrimaryPeerID == cl.seeders["NL-1"].id.PeerID
		})

		// Bring DE-1 back online and watch for up to 32s whether Leecher smoothly returns to DE-1!
		cl.resetTimeline()
		wm := startWorkload(cl)
		cl.seeders["DE-1"].link.SetBlackout(false)
		tBack := time.Now()
		var returnMS int64 = -1
		deadline := time.Now().Add(32 * time.Second)
		for time.Now().Before(deadline) {
			s := cl.leecher.node.Snapshot()
			if s.TunnelState == pool.StateConnected && s.PrimaryPeerID == cl.seeders["DE-1"].id.PeerID {
				returnMS = time.Since(tBack).Milliseconds()
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(1 * time.Second)
		wm.stop()

		snap := cl.leecher.node.Snapshot()
		res := ScenarioResult{
			Name:               "S7_CountryReturn_NL1->DE1",
			StuckDegraded:      snap.TunnelState != pool.StateConnected,
			RecoveryMS:         returnMS,
			FinalPrimary:       cl.nameOf(snap.PrimaryPeerID),
			CountryOrderOK:     cl.nameOf(snap.PrimaryPeerID) == "DE-1",
			PrimaryTransitions: cl.transitions,
			PeerTimeline:       strings.Join(cl.timeline, " -> "),
		}
		wm.fillResult(&res)
		results = append(results, res)
	})

	// Print summary table and optionally dump JSON to CHAOS_BENCH_OUT.
	var sb strings.Builder
	sb.WriteString("\n| Scenario | UDP ok% | UDP maxGap | Chunk ok% | Chunk maxGap | Chunk p95 | LongTCP | DNS ok% | Stuck | Recov ms | CountryOK | Timeline |\n")
	sb.WriteString("|---|---:|---:|---:|---:|---:|---|---:|---|---:|---|---|\n")
	for _, r := range results {
		sb.WriteString(fmt.Sprintf("| %s | %.1f%% | %dms | %.1f%% | %dms | %dms | %v (%dms) | %.1f%% | %v | %d | %v | %s |\n",
			r.Name, r.UDPDeliveryPct, r.UDPMaxGapMS, r.ChunkSuccessPct, r.ChunkMaxGapMS, r.ChunkP95MS,
			r.LongTCPSurvived, r.LongTCPMaxGapMS, r.DNSSuccessPct, r.StuckDegraded, r.RecoveryMS, r.CountryOrderOK, r.PeerTimeline))
	}
	t.Log(sb.String())

	if outPath := os.Getenv("CHAOS_BENCH_OUT"); outPath != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		_ = os.WriteFile(outPath, b, 0644)
	}
}
