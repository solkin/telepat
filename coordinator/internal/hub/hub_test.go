package hub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"telepat/coordinator/internal/admin"
	"telepat/coordinator/internal/geoip"
	"telepat/coordinator/internal/hub"
	"telepat/coordinator/internal/protocol"
	"telepat/coordinator/internal/store"
)

type testPeer struct {
	ikPub   ed25519.PublicKey
	ikPriv  ed25519.PrivateKey
	ekPub   []byte
	ekValid int64
	ekSig   []byte
	peerID  string
}

func newTestPeer(t *testing.T, now int64) *testPeer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	ek := make([]byte, protocol.X25519KeySize)
	_, _ = rand.Read(ek)
	validUntil := now + 86400
	ekSig := ed25519.Sign(priv, protocol.EKSigningPayload(ek, validUntil))
	return &testPeer{
		ikPub:   pub,
		ikPriv:  priv,
		ekPub:   ek,
		ekValid: validUntil,
		ekSig:   ekSig,
		peerID:  protocol.PeerIDFromIK(pub),
	}
}

func (p *testPeer) dialAndAuth(t *testing.T, wsURL, domain, invite string) (*websocket.Conn, protocol.AuthOK) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}

	var chal protocol.AuthChallenge
	readJSON(t, ctx, conn, &chal)
	if chal.Type != protocol.TypeAuthChallenge {
		t.Fatalf("expected auth_challenge, got %s", chal.Type)
	}
	chalBytes, err := protocol.DecodeB64Exact(chal.Nonce, protocol.ChallengeBytes)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}

	authSig := ed25519.Sign(p.ikPriv, protocol.AuthSigningPayload(chalBytes, chal.TS, domain))
	writeJSON(t, ctx, conn, protocol.AuthResponse{
		Type:         protocol.TypeAuthResponse,
		IKPub:        protocol.EncodeB64(p.ikPub),
		EKPub:        protocol.EncodeB64(p.ekPub),
		EKValidUntil: p.ekValid,
		EKSig:        protocol.EncodeB64(p.ekSig),
		AuthSig:      protocol.EncodeB64(authSig),
		ProtoVer:     protocol.ProtocolVersion,
		CoordInvite:  invite,
	})

	var ok protocol.AuthOK
	readJSON(t, ctx, conn, &ok)
	if ok.Type != protocol.TypeAuthOK {
		t.Fatalf("expected auth_ok, got %+v", ok)
	}
	return conn, ok
}

func (p *testPeer) makePresence(seq uint64, expiresAt int64) protocol.PresenceUpdate {
	desc := protocol.PresenceDescriptor{
		ActiveClients: 0,
		Charging:      true,
		ExitReady:     true,
		ExpiresAt:     expiresAt,
		HasIPv6:       true,
		LoadPct:       12,
		MaxClients:    3,
		NATType:       "eim_cone",
		NetKind:       "wifi",
		PeerID:        p.peerID,
		Seq:           seq,
	}
	payload, _ := protocol.PresenceSigningPayload(desc)
	sig := ed25519.Sign(p.ikPriv, payload)
	return protocol.PresenceUpdate{
		Type:       protocol.TypePresenceUpdate,
		Descriptor: desc,
		Sig:        protocol.EncodeB64(sig),
	}
}

func (p *testPeer) makeSignal(toPeerID string, ciphertext []byte) protocol.SignalSealed {
	toBytes, _ := hex.DecodeString(toPeerID)
	fromBytes, _ := hex.DecodeString(p.peerID)
	msgID := make([]byte, protocol.SignalMsgIDBytes)
	nonce := make([]byte, protocol.SignalNonceBytes)
	_, _ = rand.Read(msgID)
	_, _ = rand.Read(nonce)
	sig := ed25519.Sign(p.ikPriv, protocol.SignalSigningPayload(toBytes, fromBytes, msgID, nonce, ciphertext))
	return protocol.SignalSealed{
		Type:       protocol.TypeSignalSealed,
		To:         toPeerID,
		From:       p.peerID,
		MsgID:      hex.EncodeToString(msgID),
		Nonce:      protocol.EncodeB64(nonce),
		Ciphertext: protocol.EncodeB64(ciphertext),
		Sig:        protocol.EncodeB64(sig),
	}
}

func writeJSON(t *testing.T, ctx context.Context, conn *websocket.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("ws write: %v", err)
	}
}

func readJSON(t *testing.T, ctx context.Context, conn *websocket.Conn, out any) []byte {
	t.Helper()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("unmarshal %s: %v", string(raw), err)
		}
	}
	return raw
}

func setupTestServer(t *testing.T, nowFn func() time.Time) (*httptest.Server, *hub.Hub, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	st.SetClock(nowFn)
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:      "coord.test",
		STUNPorts:        []int{3478, 3479},
		MaxConnections:   64,
		AuthTimeout:      2 * time.Second,
		SignalRatePerMin: 10,
		SignalBurst:      3,
		NowFn:            nowFn,
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	t.Cleanup(func() {
		h.CloseAll(websocket.StatusGoingAway, "test done")
		srv.Close()
	})
	return srv, h, st, wsURL
}

func TestEndToEndInvitePresenceWatchSignalAndSecurity(t *testing.T) {
	var mu sync.Mutex
	curTime := time.Unix(1766960000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	_, h, st, wsURL := setupTestServer(t, nowFn)
	peerA := newTestPeer(t, nowFn().Unix())
	peerB := newTestPeer(t, nowFn().Unix())
	peerC := newTestPeer(t, nowFn().Unix())

	// Register A directly, B via one-time invite, leave C unregistered.
	if _, err := st.AddPeer(peerA.ikPub, "A"); err != nil {
		t.Fatalf("AddPeer A: %v", err)
	}
	invB, _, err := st.CreateInvite("B", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite B: %v", err)
	}

	connA, okA := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	defer connA.Close(websocket.StatusNormalClosure, "")
	if okA.PeerID != peerA.peerID || len(okA.STUNPorts) != 2 {
		t.Fatalf("unexpected auth_ok A: %+v", okA)
	}

	connB, _ := peerB.dialAndAuth(t, wsURL, "coord.test", invB)
	defer connB.Close(websocket.StatusNormalClosure, "")

	// Unregistered C trying to reuse burned invite B -> rejected with auth_error.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connC, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial C: %v", err)
	}
	var chalC protocol.AuthChallenge
	readJSON(t, ctx, connC, &chalC)
	chalBytesC, _ := protocol.DecodeB64Exact(chalC.Nonce, protocol.ChallengeBytes)
	authSigC := ed25519.Sign(peerC.ikPriv, protocol.AuthSigningPayload(chalBytesC, chalC.TS, "coord.test"))
	writeJSON(t, ctx, connC, protocol.AuthResponse{
		Type:         protocol.TypeAuthResponse,
		IKPub:        protocol.EncodeB64(peerC.ikPub),
		EKPub:        protocol.EncodeB64(peerC.ekPub),
		EKValidUntil: peerC.ekValid,
		EKSig:        protocol.EncodeB64(peerC.ekSig),
		AuthSig:      protocol.EncodeB64(authSigC),
		ProtoVer:     1,
		CoordInvite:  invB,
	})
	var errMsgC protocol.ErrorMessage
	readJSON(t, ctx, connC, &errMsgC)
	if errMsgC.Type != protocol.TypeAuthError || errMsgC.Code != "invalid_invite" {
		t.Fatalf("expected invalid_invite for reused token, got %+v", errMsgC)
	}
	_ = connC.Close(websocket.StatusNormalClosure, "")

	// A watches B (and self, which must be ignored).
	writeJSON(t, ctx, connA, protocol.WatchPeers{
		Type:  protocol.TypeWatchPeers,
		Peers: []string{peerB.peerID, peerA.peerID},
	})
	var roster protocol.PeerRoster
	readJSON(t, ctx, connA, &roster)
	if roster.Type != protocol.TypePeerRoster || len(roster.Peers) != 0 {
		t.Fatalf("expected empty initial roster, got %+v", roster)
	}

	// B publishes signed presence -> A receives peer_online.
	writeJSON(t, ctx, connB, peerB.makePresence(1, nowFn().Unix()+120))
	var online protocol.PeerOnline
	readJSON(t, ctx, connA, &online)
	if online.Type != protocol.TypePeerOnline || online.Peer.PeerID != peerB.peerID || online.Peer.Descriptor.Seq != 1 {
		t.Fatalf("unexpected peer_online: %+v", online)
	}

	// B replays stale seq=1 -> rejected with stale_seq.
	writeJSON(t, ctx, connB, peerB.makePresence(1, nowFn().Unix()+120))
	var staleErr protocol.ErrorMessage
	readJSON(t, ctx, connB, &staleErr)
	if staleErr.Code != "stale_seq" {
		t.Fatalf("expected stale_seq, got %+v", staleErr)
	}

	// A sends E2E signal_sealed to B -> B receives exact envelope unmodified.
	ct := []byte("opaque-xchacha20-poly1305-ciphertext-payload")
	sigMsg := peerA.makeSignal(peerB.peerID, ct)
	writeJSON(t, ctx, connA, sigMsg)

	var recvSig protocol.SignalSealed
	readJSON(t, ctx, connB, &recvSig)
	if recvSig != sigMsg {
		t.Fatalf("signal_sealed modified in transit: got %+v want %+v", recvSig, sigMsg)
	}

	// Replaying exact same msg_id -> rejected with duplicate_msg_id.
	writeJSON(t, ctx, connA, sigMsg)
	var dupErr protocol.ErrorMessage
	readJSON(t, ctx, connA, &dupErr)
	if dupErr.Type != protocol.TypeSignalError || dupErr.Code != "duplicate_msg_id" {
		t.Fatalf("expected duplicate_msg_id, got %+v", dupErr)
	}

	// Signaling unknown/offline C -> identical peer_offline (anti-enumeration).
	sigToC := peerA.makeSignal(peerC.peerID, ct)
	writeJSON(t, ctx, connA, sigToC)
	var offErr protocol.ErrorMessage
	readJSON(t, ctx, connA, &offErr)
	if offErr.Type != protocol.TypeSignalError || offErr.Code != "peer_offline" {
		t.Fatalf("expected peer_offline, got %+v", offErr)
	}

	// Rate limit check (burst=3 was consumed by 3 signal attempts above -> 4th rate_limited).
	sigRate := peerA.makeSignal(peerB.peerID, ct)
	writeJSON(t, ctx, connA, sigRate)
	var rlErr protocol.ErrorMessage
	readJSON(t, ctx, connA, &rlErr)
	if rlErr.Code != "rate_limited" {
		t.Fatalf("expected rate_limited on 4th burst signal, got %+v", rlErr)
	}

	// Presence expiry sweep notifies A with peer_offline(reason="presence_expired").
	mu.Lock()
	curTime = curTime.Add(125 * time.Second)
	mu.Unlock()
	if swept := h.SweepExpiredPresence(); swept != 1 {
		t.Fatalf("expected 1 expired presence swept, got %d", swept)
	}
	var expOffline protocol.PeerOffline
	readJSON(t, ctx, connA, &expOffline)
	if expOffline.Type != protocol.TypePeerOffline || expOffline.PeerID != peerB.peerID || expOffline.Reason != "presence_expired" {
		t.Fatalf("expected presence_expired peer_offline, got %+v", expOffline)
	}
}

func TestSessionReplacementAndLiveAdminRevocation(t *testing.T) {
	now := time.Unix(1766960000, 0)
	nowFn := func() time.Time { return now }

	_, h, st, wsURL := setupTestServer(t, nowFn)
	peerA := newTestPeer(t, now.Unix())
	peerB := newTestPeer(t, now.Unix())
	_, _ = st.AddPeer(peerA.ikPub, "A")
	_, _ = st.AddPeer(peerB.ikPub, "B")

	// Start admin Unix socket server in short /tmp dir (macOS sun_path <= 104B).
	sockDir, err := os.MkdirTemp("/tmp", "tp-hub-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "admin.sock")
	admSrv, err := admin.Start(sockPath, st, h)
	if err != nil {
		t.Fatalf("admin.Start: %v", err)
	}
	defer admSrv.Close(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// B watches A.
	connB, _ := peerB.dialAndAuth(t, wsURL, "coord.test", "")
	defer connB.Close(websocket.StatusNormalClosure, "")
	writeJSON(t, ctx, connB, protocol.WatchPeers{Type: protocol.TypeWatchPeers, Peers: []string{peerA.peerID}})
	var roster protocol.PeerRoster
	readJSON(t, ctx, connB, &roster)

	// A connects (session 1) and publishes presence.
	connA1, _ := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	writeJSON(t, ctx, connA1, peerA.makePresence(1, now.Unix()+120))
	var online protocol.PeerOnline
	readJSON(t, ctx, connB, &online)

	// A reconnects (session 2) BEFORE session 1 closes (Wi-Fi -> LTE race).
	connA2, _ := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	defer connA2.Close(websocket.StatusNormalClosure, "")

	// Session 1 must be closed with CloseReplaced (4001).
	_, _, err = connA1.Read(ctx)
	if websocket.CloseStatus(err) != hub.CloseReplaced {
		t.Fatalf("expected CloseReplaced (4001) on old session, got %v (err=%v)", websocket.CloseStatus(err), err)
	}

	// Online count must still be 2 (A2 + B), and B must NOT get spurious peer_offline.
	time.Sleep(50 * time.Millisecond)
	if h.OnlineCount() != 2 {
		t.Fatalf("expected 2 online peers after replacement, got %d", h.OnlineCount())
	}

	// Revoke A via live Admin Unix socket -> A2 immediately kicked with CloseRevoked (4003).
	admCli := admin.NewClient(sockPath, "")
	if err := admCli.RevokePeer(peerA.peerID); err != nil {
		t.Fatalf("admCli.RevokePeer: %v", err)
	}

	_, _, err = connA2.Read(ctx)
	if websocket.CloseStatus(err) != hub.CloseRevoked {
		t.Fatalf("expected CloseRevoked (4003) on revoked session, got %v (err=%v)", websocket.CloseStatus(err), err)
	}

	// B receives peer_offline after A2 disconnects.
	var off protocol.PeerOffline
	readJSON(t, ctx, connB, &off)
	if off.Type != protocol.TypePeerOffline || off.PeerID != peerA.peerID {
		t.Fatalf("expected peer_offline for revoked A, got %+v", off)
	}
}

func TestOversizedFrameAndWrongDomainRejected(t *testing.T) {
	now := time.Unix(1766960000, 0)
	_, _, st, wsURL := setupTestServer(t, func() time.Time { return now })
	peerA := newTestPeer(t, now.Unix())
	_, _ = st.AddPeer(peerA.ikPub, "A")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong domain in auth_sig must be rejected.
	connBad, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var chal protocol.AuthChallenge
	readJSON(t, ctx, connBad, &chal)
	chalBytes, _ := protocol.DecodeB64Exact(chal.Nonce, protocol.ChallengeBytes)
	badSig := ed25519.Sign(peerA.ikPriv, protocol.AuthSigningPayload(chalBytes, chal.TS, "phishing.evil"))
	writeJSON(t, ctx, connBad, protocol.AuthResponse{
		Type:         protocol.TypeAuthResponse,
		IKPub:        protocol.EncodeB64(peerA.ikPub),
		EKPub:        protocol.EncodeB64(peerA.ekPub),
		EKValidUntil: peerA.ekValid,
		EKSig:        protocol.EncodeB64(peerA.ekSig),
		AuthSig:      protocol.EncodeB64(badSig),
		ProtoVer:     1,
	})
	var authErr protocol.ErrorMessage
	readJSON(t, ctx, connBad, &authErr)
	if authErr.Code != "invalid_auth_sig" {
		t.Fatalf("expected invalid_auth_sig, got %+v", authErr)
	}
	_ = connBad.Close(websocket.StatusNormalClosure, "")

	// Oversized frame (> 8 KB) terminates connection cleanly.
	connA, _ := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	huge := make([]byte, protocol.MaxWSMessageBytes+128)
	for i := range huge {
		huge[i] = 'a'
	}
	_ = connA.Write(ctx, websocket.MessageText, huge)
	_, _, readErr := connA.Read(ctx)
	if readErr == nil {
		t.Fatalf("expected connection closure after oversized frame")
	}
}

func TestSignalSpoofSelfAndPresenceRateLimit(t *testing.T) {
	now := time.Unix(1766960000, 0)
	_, _, st, wsURL := setupTestServer(t, func() time.Time { return now })
	peerA := newTestPeer(t, now.Unix())
	peerB := newTestPeer(t, now.Unix())
	_, _ = st.AddPeer(peerA.ikPub, "A")
	_, _ = st.AddPeer(peerB.ikPub, "B")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	connA, _ := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	defer connA.Close(websocket.StatusNormalClosure, "")

	ct := []byte("0123456789abcdef-payload")

	// Spoofed "from" field must be rejected.
	spoof := peerB.makeSignal(peerA.peerID, ct)
	writeJSON(t, ctx, connA, spoof)
	var errMsg protocol.ErrorMessage
	readJSON(t, ctx, connA, &errMsg)
	if errMsg.Code != "spoofed_from" {
		t.Fatalf("expected spoofed_from, got %+v", errMsg)
	}

	// Self-signal must be rejected.
	selfSig := peerA.makeSignal(peerA.peerID, ct)
	writeJSON(t, ctx, connA, selfSig)
	readJSON(t, ctx, connA, &errMsg)
	if errMsg.Code != "self_signal" {
		t.Fatalf("expected self_signal, got %+v", errMsg)
	}

	// Presence rate limit (burst=10 -> 11th rejected with rate_limited).
	for seq := uint64(1); seq <= 10; seq++ {
		writeJSON(t, ctx, connA, peerA.makePresence(seq, now.Unix()+120))
	}
	writeJSON(t, ctx, connA, peerA.makePresence(11, now.Unix()+120))
	readJSON(t, ctx, connA, &errMsg)
	if errMsg.Code != "rate_limited" {
		t.Fatalf("expected presence rate_limited on 11th update, got %+v", errMsg)
	}
}

func (p *testPeer) makeTelemetry(targetID string, seq uint64, windowEnd int64, bytesRX, bytesTX uint64, rtt int) protocol.TelemetryReport {
	pl := protocol.TelemetryPayload{
		BytesRX:        bytesRX,
		BytesTX:        bytesTX,
		DisconnectKind: "none",
		LossPct:        0,
		PeriodSec:      30,
		PunchOK:        true,
		ReporterPeerID: p.peerID,
		RTTP50MS:       rtt,
		Seq:            seq,
		TargetPeerID:   targetID,
		WindowEnd:      windowEnd,
	}
	signBytes, _ := protocol.TelemetrySigningPayload(pl)
	sig := ed25519.Sign(p.ikPriv, signBytes)
	return protocol.TelemetryReport{
		Type:    protocol.TypeTelemetryReport,
		Payload: pl,
		Sig:     protocol.EncodeB64(sig),
	}
}

func TestZeroTrustTelemetryStatsAndBarChartEndToEnd(t *testing.T) {
	now := time.Unix(1766960100, 0)
	_, h, st, wsURL := setupTestServer(t, func() time.Time { return now })

	peerA := newTestPeer(t, now.Unix())
	peerB := newTestPeer(t, now.Unix())
	unknown := newTestPeer(t, now.Unix())
	_, _ = st.AddPeer(peerA.ikPub, "ClientA")
	_, _ = st.AddPeer(peerB.ikPub, "ExitB")

	sockDir, err := os.MkdirTemp("/tmp", "tp-stat-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "admin.sock")
	admSrv, err := admin.Start(sockPath, st, h)
	if err != nil {
		t.Fatalf("admin.Start: %v", err)
	}
	defer admSrv.Close(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	connA, _ := peerA.dialAndAuth(t, wsURL, "coord.test", "")
	defer connA.Close(websocket.StatusNormalClosure, "")
	connB, _ := peerB.dialAndAuth(t, wsURL, "coord.test", "")
	defer connB.Close(websocket.StatusNormalClosure, "")

	// B publishes exit_ready=true; server samples ground-truth uptime tick.
	writeJSON(t, ctx, connB, peerB.makePresence(1, now.Unix()+120))
	time.Sleep(30 * time.Millisecond)
	h.SampleAvailability()

	// 1. Self-report by B MUST be rejected (no self-inflation!).
	writeJSON(t, ctx, connB, peerB.makeTelemetry(peerB.peerID, 1, now.Unix(), 50_000_000, 10_000_000, 10))
	var selfErr protocol.ErrorMessage
	readJSON(t, ctx, connB, &selfErr)
	if selfErr.Code != "invalid_telemetry" {
		t.Fatalf("expected invalid_telemetry for self-report, got %+v", selfErr)
	}

	// 2. Valid signed report by A about B succeeds.
	// 37.5 MB in 30s = 10_000 kbps (10 Mbps).
	writeJSON(t, ctx, connA, peerA.makeTelemetry(peerB.peerID, 1, now.Unix(), 30_000_000, 7_500_000, 38))
	var ack protocol.TelemetryAck
	readJSON(t, ctx, connA, &ack)
	if ack.Type != protocol.TypeTelemetryAck || ack.TargetPeerID != peerB.peerID || ack.Seq != 1 {
		t.Fatalf("unexpected telemetry_ack: %+v", ack)
	}

	// 3. Replaying seq=1 rejected with stale_seq.
	writeJSON(t, ctx, connA, peerA.makeTelemetry(peerB.peerID, 1, now.Unix(), 30_000_000, 7_500_000, 38))
	var staleErr protocol.ErrorMessage
	readJSON(t, ctx, connA, &staleErr)
	if staleErr.Code != "stale_seq" {
		t.Fatalf("expected stale_seq on replay, got %+v", staleErr)
	}

	// 4. Reporting on unknown peer returns neutral ack (anti-enumeration) without storing it.
	writeJSON(t, ctx, connA, peerA.makeTelemetry(unknown.peerID, 1, now.Unix(), 1_000_000, 1_000_000, 50))
	var unkAck protocol.TelemetryAck
	readJSON(t, ctx, connA, &unkAck)
	if unkAck.Type != protocol.TypeTelemetryAck {
		t.Fatalf("expected neutral telemetry_ack for unknown target, got %+v", unkAck)
	}

	// 5. Query stats via peer_stats_req for [peerB, unknown] -> only peerB returned,
	//    with 12 bar-chart buckets, speed=10000 kbps, quality > 85%, and NO reporter ID leaked!
	writeJSON(t, ctx, connA, protocol.PeerStatsReq{
		Type:  protocol.TypePeerStatsReq,
		Peers: []string{peerB.peerID, unknown.peerID},
	})
	var resp protocol.PeerStatsResp
	rawResp := readJSON(t, ctx, connA, &resp)
	if strings.Contains(string(rawResp), peerA.peerID) {
		t.Fatalf("PRIVACY VIOLATION: reporter PeerID appeared in peer_stats_resp")
	}
	if resp.Type != protocol.TypePeerStatsResp || len(resp.Stats) != 1 {
		t.Fatalf("expected 1 stats entry (unknown omitted), got %+v", resp)
	}
	s := resp.Stats[0]
	if s.PeerID != peerB.peerID || len(s.Bars) != 12 || s.RecentSpeedKbps != 10_000 || s.TotalBytesWindow != 37_500_000 || s.QualityPct < 85 {
		t.Fatalf("unexpected peer B stats: %+v", s)
	}

	// 6. Verify admin Unix socket GET /peers/stats returns identical summary.
	admCli := admin.NewClient(sockPath, "")
	admStats, err := admCli.PeerStats(peerB.peerID)
	if err != nil || len(admStats) != 1 || admStats[0].QualityPct != s.QualityPct {
		t.Fatalf("unexpected admin PeerStats: %+v err=%v", admStats, err)
	}

	// 7. Zero-Trust peer_thanks: self-thank rejected, valid thank increments counter & notifies online B anonymously.
	makeThanks := func(from *testPeer, toID string, seq uint64) protocol.PeerThanks {
		pl := protocol.ThanksPayload{
			FromPeerID:   from.peerID,
			Seq:          seq,
			TargetPeerID: toID,
			TS:           now.Unix(),
		}
		sb, _ := protocol.ThanksSigningPayload(pl)
		return protocol.PeerThanks{
			Type:    protocol.TypePeerThanks,
			Payload: pl,
			Sig:     protocol.EncodeB64(ed25519.Sign(from.ikPriv, sb)),
		}
	}

	// Self-thanking rejected.
	writeJSON(t, ctx, connB, makeThanks(peerB, peerB.peerID, 1))
	var selfThkErr protocol.ErrorMessage
	readJSON(t, ctx, connB, &selfThkErr)
	if selfThkErr.Code != "invalid_thanks" {
		t.Fatalf("expected invalid_thanks for self-thanking, got %+v", selfThkErr)
	}

	// A thanks B -> A gets ack, B gets anonymous peer_thanks_received (NO sender ID!).
	writeJSON(t, ctx, connA, makeThanks(peerA, peerB.peerID, 1))
	var thkAck protocol.PeerThanksAck
	readJSON(t, ctx, connA, &thkAck)
	if thkAck.Type != protocol.TypePeerThanksAck || thkAck.TargetPeerID != peerB.peerID {
		t.Fatalf("unexpected peer_thanks_ack: %+v", thkAck)
	}
	var thkRecv protocol.PeerThanksReceived
	rawRecv := readJSON(t, ctx, connB, &thkRecv)
	if strings.Contains(string(rawRecv), peerA.peerID) {
		t.Fatalf("PRIVACY VIOLATION: sender PeerID leaked in peer_thanks_received")
	}
	if thkRecv.Type != protocol.TypePeerThanksReceived || thkRecv.TotalThanks != 1 || thkRecv.Delta != 1 {
		t.Fatalf("unexpected peer_thanks_received: %+v", thkRecv)
	}

	// Immediate second thank from A to B rejected by 5-minute cooldown.
	writeJSON(t, ctx, connA, makeThanks(peerA, peerB.peerID, 2))
	var cdErr protocol.ErrorMessage
	readJSON(t, ctx, connA, &cdErr)
	if cdErr.Code != "thanks_cooldown" {
		t.Fatalf("expected thanks_cooldown, got %+v", cdErr)
	}
}

func TestConcurrentLoadAndRaceSafety(t *testing.T) {
	now := time.Unix(1766960000, 0)
	_, h, st, wsURL := setupTestServer(t, func() time.Time { return now })

	const numPeers = 16
	peers := make([]*testPeer, numPeers)
	peerIDs := make([]string, numPeers)
	for i := 0; i < numPeers; i++ {
		peers[i] = newTestPeer(t, now.Unix())
		peerIDs[i] = peers[i].peerID
		if _, err := st.AddPeer(peers[i].ikPub, "load"); err != nil {
			t.Fatalf("AddPeer %d: %v", i, err)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < numPeers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := peers[idx]
			conn, _ := p.dialAndAuth(t, wsURL, "coord.test", "")
			defer conn.Close(websocket.StatusNormalClosure, "")

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			writeJSON(t, ctx, conn, protocol.WatchPeers{Type: protocol.TypeWatchPeers, Peers: peerIDs})
			writeJSON(t, ctx, conn, p.makePresence(1, now.Unix()+120))
			target := peerIDs[(idx+1)%numPeers]
			writeJSON(t, ctx, conn, p.makeSignal(target, []byte("0123456789abcdef-encrypted")))

			// Drain a few messages briefly.
			dctx, dcancel := context.WithTimeout(ctx, 150*time.Millisecond)
			defer dcancel()
			for {
				if _, _, err := conn.Read(dctx); err != nil {
					break
				}
			}
		}(i)
	}
	wg.Wait()

	// Wait briefly for disconnect cleanups.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.OnlineCount() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if h.OnlineCount() != 0 {
		t.Fatalf("expected 0 online peers after load test disconnect, got %d", h.OnlineCount())
	}
}

func TestOpenRegistrationAllowsWithoutInviteAndRespectsRevoke(t *testing.T) {
	now := time.Unix(1766960200, 0)
	st, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	st.SetClock(func() time.Time { return now })
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:      "coord.test",
		STUNPorts:        []int{3480, 3481},
		OpenRegistration: true,
		NowFn:            func() time.Time { return now },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	// 1. Brand-new peer connects WITHOUT any invite token -> admitted!
	p := newTestPeer(t, now.Unix())
	conn, okMsg := p.dialAndAuth(t, wsURL, "coord.test", "")
	if okMsg.PeerID != p.peerID {
		t.Fatalf("expected peer_id=%s, got %s", p.peerID, okMsg.PeerID)
	}
	_ = conn.Close(websocket.StatusNormalClosure, "")

	// 2. Revoked peer MUST still be rejected even in open mode!
	if err := st.RevokePeer(p.peerID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c2, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close(websocket.StatusNormalClosure, "")
	var chal protocol.AuthChallenge
	readJSON(t, ctx, c2, &chal)
	nonce, _ := protocol.DecodeB64Exact(chal.Nonce, protocol.ChallengeBytes)
	writeJSON(t, ctx, c2, protocol.AuthResponse{
		Type:         protocol.TypeAuthResponse,
		IKPub:        protocol.EncodeB64(p.ikPub),
		EKPub:        protocol.EncodeB64(p.ekPub),
		EKValidUntil: p.ekValid,
		EKSig:        protocol.EncodeB64(p.ekSig),
		AuthSig:      protocol.EncodeB64(ed25519.Sign(p.ikPriv, protocol.AuthSigningPayload(nonce, chal.TS, chal.Domain))),
		ProtoVer:     1,
	})
	var errMsg protocol.ErrorMessage
	readJSON(t, ctx, c2, &errMsg)
	if errMsg.Type != protocol.TypeAuthError || errMsg.Code != "revoked" {
		t.Fatalf("expected revoked auth_error in open mode, got %+v", errMsg)
	}
}

func (p *testPeer) makePresenceWithFlags(seq uint64, expiresAt int64, exitReady, publicExit bool) protocol.PresenceUpdate {
	desc := protocol.PresenceDescriptor{
		ActiveClients: 0,
		Charging:      true,
		ExitReady:     exitReady,
		ExpiresAt:     expiresAt,
		HasIPv6:       true,
		LoadPct:       10,
		MaxClients:    3,
		NATType:       "eim_cone",
		NetKind:       "wifi",
		PeerID:        p.peerID,
		PublicExit:    publicExit,
		Seq:           seq,
	}
	payload, _ := protocol.PresenceSigningPayload(desc)
	sig := ed25519.Sign(p.ikPriv, payload)
	return protocol.PresenceUpdate{
		Type:       protocol.TypePresenceUpdate,
		Descriptor: desc,
		Sig:        protocol.EncodeB64(sig),
	}
}

func TestPublicExitsCatalogAndSelfCertifiedSignaling(t *testing.T) {
	now := time.Unix(1766960300, 0)
	st, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	st.SetClock(func() time.Time { return now })
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:      "coord.test",
		STUNPorts:        []int{3480, 3481},
		OpenRegistration: true,
		NowFn:            func() time.Time { return now },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Peers: pubExit (public=true), privExit (public=false), watcher (client), friendWatcher (watches pubExit).
	pubExit := newTestPeer(t, now.Unix())
	privExit := newTestPeer(t, now.Unix())
	watcher := newTestPeer(t, now.Unix())
	friendWatcher := newTestPeer(t, now.Unix())

	cPub, _ := pubExit.dialAndAuth(t, wsURL, "coord.test", "")
	defer cPub.Close(websocket.StatusNormalClosure, "")
	cPriv, _ := privExit.dialAndAuth(t, wsURL, "coord.test", "")
	defer cPriv.Close(websocket.StatusNormalClosure, "")
	cWatch, _ := watcher.dialAndAuth(t, wsURL, "coord.test", "")
	defer cWatch.Close(websocket.StatusNormalClosure, "")
	cFriend, _ := friendWatcher.dialAndAuth(t, wsURL, "coord.test", "")
	defer cFriend.Close(websocket.StatusNormalClosure, "")

	// Publish private exit and public exit.
	writeJSON(t, ctx, cPriv, privExit.makePresenceWithFlags(1, now.Unix()+120, true, false))
	writeJSON(t, ctx, cPub, pubExit.makePresenceWithFlags(1, now.Unix()+120, true, true))

	// Wait until hub indexes public exit.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.PublicExitCount() < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	if h.PublicExitCount() != 1 {
		t.Fatalf("expected 1 public exit, got %d", h.PublicExitCount())
	}

	// Friend subscribes via watch_peers.
	writeJSON(t, ctx, cFriend, protocol.WatchPeers{Type: protocol.TypeWatchPeers, Peers: []string{pubExit.peerID}})
	var fRoster protocol.PeerRoster
	readJSON(t, ctx, cFriend, &fRoster)
	if len(fRoster.Peers) != 1 || fRoster.Peers[0].PeerID != pubExit.peerID {
		t.Fatalf("expected friend roster to contain pubExit, got %+v", fRoster)
	}

	// Watcher subscribes to public exits -> MUST see only pubExit (never privExit, never self), with IKPub.
	writeJSON(t, ctx, cWatch, protocol.WatchPublic{Type: protocol.TypeWatchPublic, Enabled: true, Limit: 10})
	var pRoster protocol.PublicRoster
	readJSON(t, ctx, cWatch, &pRoster)
	if len(pRoster.Peers) != 1 || pRoster.Peers[0].PeerID != pubExit.peerID {
		t.Fatalf("expected only pubExit in public_roster, got %+v", pRoster)
	}
	if pRoster.Peers[0].IKPub != protocol.EncodeB64(pubExit.ikPub) {
		t.Fatalf("expected ik_pub in public_roster entry, got %q", pRoster.Peers[0].IKPub)
	}
	if !pRoster.Peers[0].Descriptor.PublicExit {
		t.Fatalf("expected descriptor.public_exit=true")
	}

	// Self-certified signal_sealed from watcher -> pubExit with valid sender keys succeeds.
	sig := watcher.makeSignal(pubExit.peerID, []byte("0123456789abcdef_sealed_offer"))
	sig.FromIKPub = protocol.EncodeB64(watcher.ikPub)
	sig.FromEKPub = protocol.EncodeB64(watcher.ekPub)
	sig.FromEKValidUntil = watcher.ekValid
	sig.FromEKSig = protocol.EncodeB64(watcher.ekSig)
	writeJSON(t, ctx, cWatch, sig)

	var routed protocol.SignalSealed
	readJSON(t, ctx, cPub, &routed)
	if routed.From != watcher.peerID || routed.FromIKPub != sig.FromIKPub {
		t.Fatalf("expected routed signal with sender keys, got %+v", routed)
	}

	// Spoofed sender keys MUST be rejected with invalid_sender_keys.
	badSig := watcher.makeSignal(pubExit.peerID, []byte("0123456789abcdef_bad_keys"))
	badSig.FromIKPub = protocol.EncodeB64(privExit.ikPub)
	badSig.FromEKPub = protocol.EncodeB64(watcher.ekPub)
	badSig.FromEKValidUntil = watcher.ekValid
	badSig.FromEKSig = protocol.EncodeB64(watcher.ekSig)
	writeJSON(t, ctx, cWatch, badSig)

	var sigErr protocol.ErrorMessage
	readJSON(t, ctx, cWatch, &sigErr)
	if sigErr.Type != protocol.TypeSignalError || sigErr.Code != "invalid_sender_keys" {
		t.Fatalf("expected invalid_sender_keys error, got %+v", sigErr)
	}

	// Turning public_exit OFF (while keeping exit_ready=true) sends public_peer_offline to public watcher
	// AND peer_online (with exit_ready=true, public_exit=false) to friend watcher!
	writeJSON(t, ctx, cPub, pubExit.makePresenceWithFlags(2, now.Unix()+120, true, false))

	var pubOff protocol.PublicPeerOffline
	readJSON(t, ctx, cWatch, &pubOff)
	if pubOff.Type != protocol.TypePublicPeerOffline || pubOff.PeerID != pubExit.peerID || pubOff.Reason != "public_disabled" {
		t.Fatalf("expected public_peer_offline(public_disabled), got %+v", pubOff)
	}

	var friendUpd protocol.PeerOnline
	readJSON(t, ctx, cFriend, &friendUpd)
	if friendUpd.Type != protocol.TypePeerOnline || !friendUpd.Peer.Descriptor.ExitReady || friendUpd.Peer.Descriptor.PublicExit {
		t.Fatalf("expected friend peer_online with exit_ready=true, public_exit=false, got %+v", friendUpd)
	}
}

func TestDisablePublicExitsServerPolicy(t *testing.T) {
	now := time.Unix(1766960400, 0)
	st, _ := store.Open(filepath.Join(t.TempDir(), "store.json"))
	st.SetClock(func() time.Time { return now })
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:        "coord.test",
		STUNPorts:          []int{3480, 3481},
		OpenRegistration:   true,
		DisablePublicExits: true,
		NowFn:              func() time.Time { return now },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p1 := newTestPeer(t, now.Unix())
	p2 := newTestPeer(t, now.Unix())
	c1, _ := p1.dialAndAuth(t, wsURL, "coord.test", "")
	defer c1.Close(websocket.StatusNormalClosure, "")
	c2, _ := p2.dialAndAuth(t, wsURL, "coord.test", "")
	defer c2.Close(websocket.StatusNormalClosure, "")

	writeJSON(t, ctx, c1, p1.makePresenceWithFlags(1, now.Unix()+120, true, true))
	writeJSON(t, ctx, c2, protocol.WatchPublic{Type: protocol.TypeWatchPublic, Enabled: true})
	var roster protocol.PublicRoster
	readJSON(t, ctx, c2, &roster)
	if len(roster.Peers) != 0 || h.PublicExitCount() != 0 {
		t.Fatalf("expected empty public catalog when DisablePublicExits=true, got %d / %d", len(roster.Peers), h.PublicExitCount())
	}
}

func TestOfflineMailboxDeliveryOnReconnect(t *testing.T) {
	now := time.Unix(1766960800, 0)
	st, _ := store.Open(filepath.Join(t.TempDir(), "store.json"))
	st.SetClock(func() time.Time { return now })
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:      "coord.test",
		STUNPorts:        []int{3480, 3481},
		OpenRegistration: true,
		NowFn:            func() time.Time { return now },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	alice := newTestPeer(t, now.Unix())
	bob := newTestPeer(t, now.Unix())
	unknown := newTestPeer(t, now.Unix())

	// Alice authenticates once so she exists in the coordinator store, then goes offline.
	cAlice1, _ := alice.dialAndAuth(t, wsURL, "coord.test", "")
	_ = cAlice1.Close(websocket.StatusNormalClosure, "bye")
	// Wait briefly for hub unregister.
	for i := 0; i < 40 && h.OnlineCount() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	// Bob connects and sends an E2E mutual friend_accept envelope while Alice is offline.
	cBob, _ := bob.dialAndAuth(t, wsURL, "coord.test", "")
	defer cBob.Close(websocket.StatusNormalClosure, "")

	sig := bob.makeSignal(alice.peerID, []byte("0123456789abcdef_friend_accept"))
	sig.FromIKPub = protocol.EncodeB64(bob.ikPub)
	sig.FromEKPub = protocol.EncodeB64(bob.ekPub)
	sig.FromEKValidUntil = bob.ekValid
	sig.FromEKSig = protocol.EncodeB64(bob.ekSig)
	sig.StoreIfOffline = true
	writeJSON(t, ctx, cBob, sig)

	var queued protocol.SignalQueued
	readJSON(t, ctx, cBob, &queued)
	if queued.Type != protocol.TypeSignalQueued || queued.MsgID != sig.MsgID {
		t.Fatalf("expected signal_queued ack, got %+v", queued)
	}

	// Sending to an unregistered peer with StoreIfOffline still returns signal_queued (anti-enumeration)
	// without storing anything.
	unkSig := bob.makeSignal(unknown.peerID, []byte("0123456789abcdef_unknown_peer"))
	unkSig.StoreIfOffline = true
	writeJSON(t, ctx, cBob, unkSig)
	var unkQueued protocol.SignalQueued
	readJSON(t, ctx, cBob, &unkQueued)
	if unkQueued.Type != protocol.TypeSignalQueued {
		t.Fatalf("expected anti-enumeration signal_queued, got %+v", unkQueued)
	}

	// Alice comes back online later and immediately receives Bob's opaque envelope.
	cAlice2, _ := alice.dialAndAuth(t, wsURL, "coord.test", "")
	defer cAlice2.Close(websocket.StatusNormalClosure, "")

	var delivered protocol.SignalSealed
	readJSON(t, ctx, cAlice2, &delivered)
	if delivered.Type != protocol.TypeSignalSealed ||
		delivered.From != bob.peerID ||
		delivered.MsgID != sig.MsgID ||
		delivered.FromIKPub != sig.FromIKPub ||
		delivered.StoreIfOffline {
		t.Fatalf("unexpected delivered mailbox envelope: %+v", delivered)
	}
}

func TestThanksHistorySelfOnlyPrivacyAndLiveMeta(t *testing.T) {
	now := time.Unix(1766961000, 0)
	st, _ := store.Open(filepath.Join(t.TempDir(), "store.json"))
	st.SetClock(func() time.Time { return now })
	geo, _ := geoip.Open("")
	h := hub.New(st, geo, nil, hub.Options{
		CoordDomain:      "coord.test",
		STUNPorts:        []int{3480, 3481},
		OpenRegistration: true,
		NowFn:            func() time.Time { return now },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	seeder := newTestPeer(t, now.Unix())
	thanker := newTestPeer(t, now.Unix())
	cSeeder, _ := seeder.dialAndAuth(t, wsURL, "coord.test", "")
	defer cSeeder.Close(websocket.StatusNormalClosure, "")
	cThanker, _ := thanker.dialAndAuth(t, wsURL, "coord.test", "")
	defer cThanker.Close(websocket.StatusNormalClosure, "")

	// Thanker publishes display name in presence.
	pres := thanker.makePresence(1, now.Unix()+120)
	pres.Descriptor.DisplayName = "Alex"
	payload, _ := protocol.PresenceSigningPayload(pres.Descriptor)
	pres.Sig = protocol.EncodeB64(ed25519.Sign(thanker.ikPriv, payload))
	writeJSON(t, ctx, cThanker, pres)
	time.Sleep(30 * time.Millisecond)

	// Thanker sends thanks to seeder.
	tp := protocol.ThanksPayload{
		FromPeerID:   thanker.peerID,
		Seq:          1,
		TargetPeerID: seeder.peerID,
		TS:           now.Unix(),
	}
	tpBytes, _ := protocol.ThanksSigningPayload(tp)
	writeJSON(t, ctx, cThanker, protocol.PeerThanks{
		Type:    protocol.TypePeerThanks,
		Payload: tp,
		Sig:     protocol.EncodeB64(ed25519.Sign(thanker.ikPriv, tpBytes)),
	})

	var ack protocol.PeerThanksAck
	readJSON(t, ctx, cThanker, &ack)
	if ack.Type != protocol.TypePeerThanksAck {
		t.Fatalf("expected peer_thanks_ack, got %+v", ack)
	}

	var recv protocol.PeerThanksReceived
	readJSON(t, ctx, cSeeder, &recv)
	if recv.TotalThanks != 1 || recv.FromName != "Alex" {
		t.Fatalf("unexpected live thanks received: %+v", recv)
	}

	// Seeder querying own stats receives RecentThanks.
	writeJSON(t, ctx, cSeeder, protocol.PeerStatsReq{Type: protocol.TypePeerStatsReq, Peers: []string{seeder.peerID}})
	var selfResp protocol.PeerStatsResp
	readJSON(t, ctx, cSeeder, &selfResp)
	if len(selfResp.Stats) != 1 || len(selfResp.Stats[0].RecentThanks) != 1 || selfResp.Stats[0].RecentThanks[0].FromName != "Alex" {
		t.Fatalf("expected seeder self stats to include RecentThanks, got %+v", selfResp)
	}

	// Third party querying seeder stats MUST NOT see RecentThanks (privacy invariant).
	writeJSON(t, ctx, cThanker, protocol.PeerStatsReq{Type: protocol.TypePeerStatsReq, Peers: []string{seeder.peerID}})
	var otherResp protocol.PeerStatsResp
	readJSON(t, ctx, cThanker, &otherResp)
	if len(otherResp.Stats) != 1 || len(otherResp.Stats[0].RecentThanks) != 0 {
		t.Fatalf("SECURITY FAILURE: third party saw RecentThanks: %+v", otherResp)
	}
}
