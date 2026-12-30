package proxy

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/egress"
)

func packTestDNSQuery(t *testing.T, id uint16, name string, qType dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET},
		},
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return raw
}

func TestExitDNSBlocksLANAndRebindingAndCountsQuota(t *testing.T) {
	// Mock upstream DNS server that answers "rebind.example." with 192.168.1.1
	// and "public.example." with 93.184.216.34.
	var upstreamHits atomic.Int32
	dnsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := dnsConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			ip := [4]byte{93, 184, 216, 34}
			if q.Name.String() == "rebind.example." {
				ip = [4]byte{192, 168, 1, 1}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: ip},
					},
				},
			}
			wire, _ := resp.Pack()
			_, _ = dnsConn.WriteToUDP(wire, from)
		}
	}()

	exitID, _ := tpcrypto.GenerateIdentity(0)
	clientID, _ := tpcrypto.GenerateIdentity(0)
	exitTrust := tpcrypto.NewTrustStore()
	_ = exitTrust.Upsert(tpcrypto.TrustedPeer{IKPub: clientID.IKPub, EKPub: clientID.EKPub, CanConnectAsClient: true, MaxStreams: 16})

	exitTLS, _ := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	clientTLS, _ := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)

	srvUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	limiter := egress.NewLimiter(50, 0)
	exitSrv := NewExitServer(ExitConfig{
		TrustStore:     exitTrust,
		Filter:         egress.Filter{AllowLoopbackForTesting: true},
		Limiter:        limiter,
		LocalDNSServer: dnsConn.LocalAddr().String(),
		MaxClients:     2,
	})
	go func() { _ = exitSrv.ServeListener(ctx, ln) }()

	cliUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()
	qConn, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), clientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewPeerSession(ctx, exitID.PeerID, qConn, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close("done")

	// 1. LAN hostname query MUST be refused WITHOUT touching upstream DNS!
	lanResp, err := sess.QueryDNS(ctx, packTestDNSQuery(t, 0x1001, "nas.local.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("expected REFUSED DNS wire reply for nas.local., got err: %v", err)
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(lanResp); err != nil || parsed.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expected RCodeRefused for nas.local., got rcode=%v err=%v", parsed.RCode, err)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream DNS was queried %d times for forbidden nas.local.!", upstreamHits.Load())
	}

	// 2. Private IP answer (DNS rebinding) MUST be refused!
	rebindResp, err := sess.QueryDNS(ctx, packTestDNSQuery(t, 0x1002, "rebind.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("expected REFUSED DNS wire reply for rebind.example., got err: %v", err)
	}
	var parsedRebind dnsmessage.Message
	if err := parsedRebind.Unpack(rebindResp); err != nil || parsedRebind.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expected RCodeRefused for private A answer, got rcode=%v err=%v", parsedRebind.RCode, err)
	}

	// 3. Valid public domain query succeeds and is accounted in Limiter!
	beforeBytes := limiter.UsedTodayBytes()
	pubResp, err := sess.QueryDNS(ctx, packTestDNSQuery(t, 0x1003, "public.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("public.example. DNS query failed: %v", err)
	}
	var parsedPub dnsmessage.Message
	if err := parsedPub.Unpack(pubResp); err != nil || parsedPub.RCode != dnsmessage.RCodeSuccess || len(parsedPub.Answers) != 1 {
		t.Fatalf("unexpected public DNS response: rcode=%v answers=%d err=%v", parsedPub.RCode, len(parsedPub.Answers), err)
	}
	if limiter.UsedTodayBytes() <= beforeBytes {
		t.Fatalf("expected DNS traffic to be accounted in Limiter, before=%d after=%d", beforeBytes, limiter.UsedTodayBytes())
	}
}

func TestExitBroadcastDrainForceClosesLingeringClients(t *testing.T) {
	exitID, _ := tpcrypto.GenerateIdentity(0)
	clientID, _ := tpcrypto.GenerateIdentity(0)
	exitTrust := tpcrypto.NewTrustStore()
	_ = exitTrust.Upsert(tpcrypto.TrustedPeer{IKPub: clientID.IKPub, EKPub: clientID.EKPub, CanConnectAsClient: true, MaxStreams: 16})

	exitTLS, _ := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	clientTLS, _ := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)

	srvUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitSrv := NewExitServer(ExitConfig{
		TrustStore: exitTrust,
		Filter:     egress.Filter{AllowLoopbackForTesting: true},
		MaxClients: 2,
	})
	go func() { _ = exitSrv.ServeListener(ctx, ln) }()

	cliUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()
	qConn, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), clientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	deadCh := make(chan string, 1)
	sess, err := NewPeerSession(ctx, exitID.PeerID, qConn, true, nil, func(reason string) {
		deadCh <- reason
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close("done")

	if !sess.ProbeAlive(1 * time.Second) {
		t.Fatal("initial probe failed")
	}

	// BroadcastDrain with 250ms grace MUST force-close a client that ignores CtrlDrain!
	exitSrv.BroadcastDrain(250, DrainUserOff)

	select {
	case <-deadCh:
		// Success: ExitServer force-closed the QUIC connection after grace period.
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("BroadcastDrain failed to force-close lingering client connection after graceMs")
	}
}

func TestExitPublicDuplicateEvictionAndSharedStreamCap(t *testing.T) {
	// Echo TCP server so streams stay open while we test the per-peer cap.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	exitID, _ := tpcrypto.GenerateIdentity(0)
	pubID, _ := tpcrypto.GenerateIdentity(0)
	trustedID, _ := tpcrypto.GenerateIdentity(0)

	exitTLS, _ := tpcrypto.BuildExitTLSConfigWithAuth(exitID, func(peerID string, ikPub ed25519.PublicKey) error {
		return nil
	})
	pubTLS, _ := tpcrypto.BuildClientTLSConfigForKey(pubID, exitID.PeerID, exitID.IKPub)
	trustedTLS, _ := tpcrypto.BuildClientTLSConfigForKey(trustedID, exitID.PeerID, exitID.IKPub)

	srvUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitSrv := NewExitServer(ExitConfig{
		AuthorizeClient: func(peerID string, _ ed25519.PublicKey) (ClientRole, int, bool) {
			if peerID == trustedID.PeerID {
				return RoleTrusted, 2, true
			}
			return RolePublic, 2, true
		},
		Filter:     egress.Filter{AllowLoopbackForTesting: true},
		MaxClients: 3,
	})
	go func() { _ = exitSrv.ServeListener(ctx, ln) }()

	dial := func(tlsCfg *tpcrypto.Identity, isPub bool) (*PeerSession, chan string, func()) {
		u, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		tr := &quic.Transport{Conn: u}
		cfg := trustedTLS
		if isPub {
			cfg = pubTLS
		}
		qc, err := tr.Dial(ctx, srvUDP.LocalAddr(), cfg, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		deadCh := make(chan string, 1)
		ps, err := NewPeerSession(ctx, exitID.PeerID, qc, true, nil, func(r string) { deadCh <- r }, nil)
		if err != nil {
			t.Fatalf("NewPeerSession: %v", err)
		}
		return ps, deadCh, func() {
			ps.Close("done")
			_ = tr.Close()
			_ = u.Close()
		}
	}

	// 1. RolePublic duplicate connection MUST immediately evict the older connection.
	pub1, pub1Dead, cleanPub1 := dial(pubID, true)
	defer cleanPub1()
	if !pub1.ProbeAlive(1 * time.Second) {
		t.Fatal("pub1 not alive")
	}
	pub2, _, cleanPub2 := dial(pubID, true)
	defer cleanPub2()
	if !pub2.ProbeAlive(1 * time.Second) {
		t.Fatal("pub2 not alive")
	}
	select {
	case <-pub1Dead:
	case <-time.After(1 * time.Second):
		t.Fatal("expected older RolePublic duplicate connection to be evicted immediately")
	}

	// 2. RoleTrusted with 2 concurrent connections MUST share the per-peer maxStreams=2 cap!
	tr1, _, cleanTr1 := dial(trustedID, false)
	defer cleanTr1()
	tr2, _, cleanTr2 := dial(trustedID, false)
	defer cleanTr2()

	dst := TargetAddr{IP: netip.MustParseAddr("127.0.0.1"), Port: tcpPort}
	st1, err := tr1.DialTCP(ctx, dst)
	if err != nil {
		t.Fatalf("stream 1 on tr1 failed: %v", err)
	}
	defer st1.Close()
	st2, err := tr2.DialTCP(ctx, dst)
	if err != nil {
		t.Fatalf("stream 2 on tr2 failed: %v", err)
	}
	defer st2.Close()

	// 3rd stream across either connection MUST be rejected by shared per-peer cap!
	if st3, err := tr2.DialTCP(ctx, dst); err == nil {
		_ = st3.Close()
		t.Fatal("expected 3rd stream across duplicate connections to fail shared per-peer maxStreams=2")
	}
}
