package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	tpcrypto "telepat/core/pkg/crypto"
)

func TestHeartbeatToleratesMissedPongWhileRxFlowsAndFailsFastWhenSilent(t *testing.T) {
	origActive := dpdActiveInterval
	origIdle := dpdIdleInterval
	origProbe := dpdProbeTimeout
	origGrace := dpdRecentRxGrace
	origRetry := dpdRetryBackoff
	dpdActiveInterval = 60 * time.Millisecond
	dpdIdleInterval = 60 * time.Millisecond
	dpdProbeTimeout = 60 * time.Millisecond
	dpdRecentRxGrace = 120 * time.Millisecond
	dpdRetryBackoff = 30 * time.Millisecond
	defer func() {
		dpdActiveInterval = origActive
		dpdIdleInterval = origIdle
		dpdProbeTimeout = origProbe
		dpdRecentRxGrace = origGrace
		dpdRetryBackoff = origRetry
	}()

	exitID, err := tpcrypto.GenerateIdentity(0)
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := tpcrypto.GenerateIdentity(0)
	if err != nil {
		t.Fatal(err)
	}
	exitTrust := tpcrypto.NewTrustStore()
	if err := exitTrust.Upsert(tpcrypto.TrustedPeer{
		IKPub:              clientID.IKPub,
		EKPub:              clientID.EKPub,
		CanConnectAsClient: true,
		MaxStreams:         16,
	}); err != nil {
		t.Fatal(err)
	}

	exitTLS, err := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)
	if err != nil {
		t.Fatal(err)
	}

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var sendDatagrams atomic.Bool
	sendDatagrams.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Mock Exit that intentionally ignores CtrlPing (simulating Stream 0 congestion/delay)
	// while streaming UDP datagrams, then goes completely silent.
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		ctrl, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			for {
				if _, _, err := ReadControlFrame(ctrl); err != nil {
					return
				}
				// Intentionally do NOT reply with CtrlPong.
			}
		}()
		dg, _ := EncodeUDPDatagram(1, TargetAddr{IP: netip.MustParseAddr("1.1.1.1"), Port: 53}, []byte("ok"))
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if sendDatagrams.Load() {
					_ = conn.SendDatagram(dg)
				}
			}
		}
	}()

	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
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
	defer sess.Close("test done")

	// Phase 1: PONG is missing, but RX datagrams arrive every 40ms -> session MUST stay alive
	// well past 3x probe cycles!
	select {
	case reason := <-deadCh:
		t.Fatalf("session died prematurely while RX was flowing: %s", reason)
	case <-time.After(450 * time.Millisecond):
	}
	if sess.IsClosed() {
		t.Fatal("expected session to stay open while inbound RX is flowing")
	}

	// Phase 2: Exit goes completely silent -> DPD MUST detect death quickly!
	sendDatagrams.Store(false)
	select {
	case reason := <-deadCh:
		if reason != "dpd 3 missed heartbeats" {
			t.Fatalf("unexpected dead reason: %q", reason)
		}
	case <-time.After(900 * time.Millisecond):
		t.Fatal("expected session to fail fast once both PONG and RX stopped")
	}
}

func TestSetActiveWakesHeartbeatFromIdleSleep(t *testing.T) {
	origActive := dpdActiveInterval
	origIdle := dpdIdleInterval
	origProbe := dpdProbeTimeout
	origGrace := dpdRecentRxGrace
	origRetry := dpdRetryBackoff
	dpdActiveInterval = 40 * time.Millisecond
	dpdIdleInterval = 10 * time.Second // Long standby sleep!
	dpdProbeTimeout = 50 * time.Millisecond
	dpdRecentRxGrace = 50 * time.Millisecond
	dpdRetryBackoff = 20 * time.Millisecond
	defer func() {
		dpdActiveInterval = origActive
		dpdIdleInterval = origIdle
		dpdProbeTimeout = origProbe
		dpdRecentRxGrace = origGrace
		dpdRetryBackoff = origRetry
	}()

	exitID, _ := tpcrypto.GenerateIdentity(0)
	clientID, _ := tpcrypto.GenerateIdentity(0)
	exitTrust := tpcrypto.NewTrustStore()
	_ = exitTrust.Upsert(tpcrypto.TrustedPeer{
		IKPub:              clientID.IKPub,
		EKPub:              clientID.EKPub,
		CanConnectAsClient: true,
		MaxStreams:         16,
	})
	exitTLS, _ := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	clientTLS, _ := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)

	srvUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, _ := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Silent Exit (never answers PING).
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		ctrl, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		for {
			if _, _, err := ReadControlFrame(ctrl); err != nil {
				return
			}
		}
	}()

	cliUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()
	qConn, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), clientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}

	deadCh := make(chan string, 1)
	// Start as STANDBY (active=false) -> heartbeatLoop enters 10s idle sleep!
	sess, err := NewPeerSession(ctx, exitID.PeerID, qConn, false, nil, func(reason string) {
		deadCh <- reason
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close("done")

	time.Sleep(80 * time.Millisecond)
	// Promote to ACTIVE -> MUST wake heartbeatLoop immediately and detect dead well before 10s!
	sess.SetActive(true)

	select {
	case <-deadCh:
	case <-time.After(1 * time.Second):
		t.Fatal("SetActive(true) failed to wake heartbeatLoop from 10s standby sleep")
	}
}

func TestTwoPhaseDPDFiresStallBeforeHardDead(t *testing.T) {
	origActive := dpdActiveInterval
	origIdle := dpdIdleInterval
	origProbe := dpdProbeTimeout
	origGrace := dpdRecentRxGrace
	origRetry := dpdRetryBackoff
	dpdActiveInterval = 40 * time.Millisecond
	dpdIdleInterval = 1 * time.Second
	dpdProbeTimeout = 60 * time.Millisecond
	dpdRecentRxGrace = 40 * time.Millisecond
	dpdRetryBackoff = 30 * time.Millisecond
	defer func() {
		dpdActiveInterval = origActive
		dpdIdleInterval = origIdle
		dpdProbeTimeout = origProbe
		dpdRecentRxGrace = origGrace
		dpdRetryBackoff = origRetry
	}()

	exitID, _ := tpcrypto.GenerateIdentity(0)
	clientID, _ := tpcrypto.GenerateIdentity(0)
	exitTrust := tpcrypto.NewTrustStore()
	_ = exitTrust.Upsert(tpcrypto.TrustedPeer{
		IKPub:              clientID.IKPub,
		EKPub:              clientID.EKPub,
		CanConnectAsClient: true,
		MaxStreams:         16,
	})
	exitTLS, _ := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	clientTLS, _ := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)

	srvUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, _ := srvTr.Listen(exitTLS, &quic.Config{EnableDatagrams: true})
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		ctrl, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		for {
			if _, _, err := ReadControlFrame(ctrl); err != nil {
				return
			}
		}
	}()

	cliUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()
	qConn, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), clientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}

	stallCh := make(chan time.Time, 1)
	deadCh := make(chan time.Time, 1)
	sess, err := NewPeerSession(ctx, exitID.PeerID, qConn, true, nil, func(string) {
		deadCh <- time.Now()
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close("done")
	sess.SetOnStall(func() {
		stallCh <- time.Now()
	})

	var tStall, tDead time.Time
	select {
	case tStall = <-stallCh:
	case <-time.After(1 * time.Second):
		t.Fatal("Phase-1 onStall never fired")
	}
	if sess.IsClosed() {
		t.Fatal("session must remain open when Phase-1 onStall fires")
	}
	select {
	case tDead = <-deadCh:
	case <-time.After(1 * time.Second):
		t.Fatal("Phase-2 onDead never fired")
	}
	if !tStall.Before(tDead) {
		t.Fatalf("expected Phase-1 stall (%v) strictly before Phase-2 dead (%v)", tStall, tDead)
	}
}

func TestExitDeduplicatesSamePeerAgainstMaxClients(t *testing.T) {
	exitID, _ := tpcrypto.GenerateIdentity(0)
	clientID, _ := tpcrypto.GenerateIdentity(0)
	otherID, _ := tpcrypto.GenerateIdentity(0)

	exitTrust := tpcrypto.NewTrustStore()
	for _, cid := range []*tpcrypto.Identity{clientID, otherID} {
		_ = exitTrust.Upsert(tpcrypto.TrustedPeer{
			IKPub:              cid.IKPub,
			EKPub:              cid.EKPub,
			CanConnectAsClient: true,
			MaxStreams:         16,
		})
	}
	exitTLS, _ := tpcrypto.BuildExitTLSConfig(exitID, exitTrust)
	clientTLS, _ := tpcrypto.BuildClientTLSConfigForKey(clientID, exitID.PeerID, exitID.IKPub)
	otherTLS, _ := tpcrypto.BuildClientTLSConfigForKey(otherID, exitID.PeerID, exitID.IKPub)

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

	// MaxClients = 1: same peer reconnecting rapidly MUST NOT be rejected as max_clients,
	// while a distinct second peer MUST still be rejected.
	exitSrv := NewExitServer(ExitConfig{
		TrustStore: exitTrust,
		MaxClients: 1,
	})
	go func() { _ = exitSrv.ServeListener(ctx, ln) }()

	dialOne := func(tlsCfg *tpcrypto.Identity, isOther bool) (*PeerSession, func(), error) {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return nil, nil, err
		}
		tr := &quic.Transport{Conn: u}
		cfg := clientTLS
		if isOther {
			cfg = otherTLS
		}
		dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
		qc, err := tr.Dial(dctx, srvUDP.LocalAddr(), cfg, &quic.Config{EnableDatagrams: true})
		dcancel()
		if err != nil {
			_ = tr.Close()
			_ = u.Close()
			return nil, nil, err
		}
		ps, err := NewPeerSession(ctx, exitID.PeerID, qc, true, nil, nil, nil)
		if err != nil {
			_ = qc.CloseWithError(0, "")
			_ = tr.Close()
			_ = u.Close()
			return nil, nil, err
		}
		cleanup := func() {
			ps.Close("done")
			_ = tr.Close()
			_ = u.Close()
		}
		return ps, cleanup, nil
	}

	ps1, clean1, err := dialOne(clientID, false)
	if err != nil || !ps1.ProbeAlive(1*time.Second) {
		t.Fatalf("first session failed: %v", err)
	}
	defer clean1()

	// Same peer opens a 2nd session while 1st is still open (simulates reconnect after blackout):
	ps2, clean2, err := dialOne(clientID, false)
	if err != nil || !ps2.ProbeAlive(1*time.Second) {
		t.Fatalf("same-peer reconnect was rejected against MaxClients=1: %v", err)
	}
	defer clean2()

	if got := exitSrv.ActiveClients(); got != 1 {
		t.Fatalf("expected ActiveClients=1 deduplicated, got %d", got)
	}

	// Distinct 2nd peer MUST be rejected when MaxClients=1 is occupied.
	psOther, cleanOther, err := dialOne(otherID, true)
	if err == nil {
		alive := psOther.ProbeAlive(400 * time.Millisecond)
		cleanOther()
		if alive {
			t.Fatal("expected distinct 2nd peer to be rejected by MaxClients=1")
		}
	}
}
