package signal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/punch"
)

// PeerPresence captures a remote peer's verified presence from the Coordinator.
type PeerPresence struct {
	PeerID          string
	DisplayName     string
	ObservedCountry string
	ExitReady       bool
	PublicExit      bool
	IsPublic        bool // True when received from watch_public catalog (not Trust Store)
	NATType         string
	NetKind         string
	HasIPv6         bool
	Charging        bool
	LoadPct         int
	ActiveClients   int
	MaxClients      int
	IKPub           ed25519.PublicKey
	EKPub           []byte
}

// SenderKeys holds a locally verified sender's public keys for self-certified public dial offers.
type SenderKeys struct {
	PeerID       string
	IKPub        ed25519.PublicKey
	EKPub        []byte
	EKValidUntil int64
	EKSig        []byte
}

// SealedSignal is the decrypted inner payload of signal_sealed (never seen by Coordinator).
type SealedSignal struct {
	Kind         string            `json:"kind"` // "dial_offer" | "dial_answer" | "friend_accept" | "friend_ack"
	SessionID    string            `json:"session_id,omitempty"`
	PunchNonceA  string            `json:"punch_nonce_a,omitempty"`
	PunchNonceB  string            `json:"punch_nonce_b,omitempty"`
	Candidates   []punch.Candidate `json:"candidates,omitempty"`
	DisplayName  string            `json:"display_name,omitempty"`
	Country      string            `json:"country,omitempty"`
	InviteToken  string            `json:"invite_token,omitempty"`
	Accept       bool              `json:"accept,omitempty"`
	PunchDelayMS int               `json:"punch_delay_ms,omitempty"`
	RejectReason string            `json:"reject_reason,omitempty"`
	TSMS         int64             `json:"ts_ms"`
}

// Handlers receives async signaling events from the Coordinator.
type Handlers struct {
	OnAuthenticated     func(country string, stunPorts []int)
	OnDisconnected      func(err error)
	OnPeerOnline        func(p PeerPresence)
	OnPeerOffline       func(peerID, reason string)
	OnPublicRoster      func(peers []PeerPresence)
	OnPublicPeerOnline  func(p PeerPresence)
	OnPublicPeerOffline func(peerID, reason string)
	OnPeerStats         func(rawJSON string)
	OnDialOffer         func(fromPeerID string, offer SealedSignal)
	OnPublicDialOffer   func(sender SenderKeys, offer SealedSignal)
	AllowPublicOffers   func() bool
	AllowFriendAccepts  func() bool
	LookupPublicPeer    func(peerID string) (PeerPresence, bool)
	OnDialAnswer        func(fromPeerID string, answer SealedSignal)
	OnSignalError       func(msgID, code, message string)
	OnFriendAccept      func(sender SenderKeys, msg SealedSignal)
	OnFriendAck         func(fromPeerID string, msg SealedSignal)
	OnThanksReceived    func(totalThanks, delta uint64)
	OnThanksDetail      func(totalThanks, delta uint64, fromName, fromCountry string, ts int64)
}

// Client manages the authenticated WSS Control Plane connection to the Coordinator.
type Client struct {
	id         *tpcrypto.Identity
	trustStore *tpcrypto.TrustStore
	handlers   Handlers

	wsMu    sync.Mutex
	writeMu sync.Mutex
	presMu  sync.Mutex
	ws      *websocket.Conn

	presSeq atomic.Uint64
	telSeq  atomic.Uint64
	thkSeq  atomic.Uint64
}

func NewClient(id *tpcrypto.Identity, trustStore *tpcrypto.TrustStore, handlers Handlers) *Client {
	c := &Client{
		id:         id,
		trustStore: trustStore,
		handlers:   handlers,
	}
	c.presSeq.Store(uint64(time.Now().Unix()))
	c.telSeq.Store(uint64(time.Now().Unix()))
	c.thkSeq.Store(uint64(time.Now().Unix()))
	return c
}

// Connect authenticates via RFC-0001 Ed25519 challenge-response and starts the read loop.
// ctx governs the lifetime of the WebSocket read loop; handshake uses an internal 10s timeout.
func (c *Client) Connect(ctx context.Context, wsURL, inviteToken string) error {
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return err
	}
	fallbackDomain := parsed.Hostname()

	hsCtx, hsCancel := context.WithTimeout(ctx, 10*time.Second)
	defer hsCancel()

	conn, _, err := websocket.Dial(hsCtx, wsURL, nil)
	if err != nil {
		return fmt.Errorf("dial coordinator: %w", err)
	}
	// Server rosters (peer_roster / public_roster up to 64 entries) can exceed 16 KB.
	conn.SetReadLimit(128 * 1024)

	// 1. Read auth_challenge.
	_, raw, err := conn.Read(hsCtx)
	if err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return err
	}
	var chal struct {
		Type   string `json:"t"`
		Nonce  string `json:"nonce"`
		TS     int64  `json:"ts"`
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(raw, &chal); err != nil || chal.Type != "auth_challenge" {
		_ = conn.Close(websocket.StatusPolicyViolation, "")
		return errors.New("expected auth_challenge")
	}
	chalBytes, err := tpcrypto.DecodeB64Exact(chal.Nonce, 32)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "")
		return err
	}
	domain := strings.TrimSpace(chal.Domain)
	if domain == "" {
		domain = fallbackDomain
	}
	isLoopbackHost := strings.EqualFold(fallbackDomain, "localhost") ||
		fallbackDomain == "127.0.0.1" ||
		fallbackDomain == "::1"
	if !isLoopbackHost && !strings.EqualFold(domain, fallbackDomain) {
		_ = conn.Close(websocket.StatusPolicyViolation, "coordinator domain mismatch")
		return fmt.Errorf("coordinator auth domain mismatch: server=%q expected=%q", domain, fallbackDomain)
	}

	// 2. Send signed auth_response.
	authSig := ed25519.Sign(c.id.IKPriv, tpcrypto.AuthSigningPayload(chalBytes, chal.TS, domain))
	authResp := map[string]any{
		"t":              "auth_response",
		"ik_pub":         tpcrypto.EncodeB64(c.id.IKPub),
		"ek_pub":         tpcrypto.EncodeB64(c.id.EKPub),
		"ek_valid_until": c.id.EKValidUntil,
		"ek_sig":         tpcrypto.EncodeB64(c.id.EKSig),
		"auth_sig":       tpcrypto.EncodeB64(authSig),
		"proto_ver":      1,
	}
	if inviteToken != "" {
		authResp["coord_invite"] = inviteToken
	}
	if err := writeJSON(hsCtx, conn, authResp); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return err
	}

	// 3. Read auth_ok.
	_, okRaw, err := conn.Read(hsCtx)
	if err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return err
	}
	var okMsg struct {
		Type            string `json:"t"`
		ObservedCountry string `json:"observed_country"`
		STUNPorts       []int  `json:"stun_ports"`
		Code            string `json:"code"`
		Message         string `json:"message"`
	}
	if err := json.Unmarshal(okRaw, &okMsg); err != nil || okMsg.Type != "auth_ok" {
		_ = conn.Close(websocket.StatusPolicyViolation, "")
		return fmt.Errorf("coordinator auth rejected: %s %s", okMsg.Code, okMsg.Message)
	}

	c.wsMu.Lock()
	if c.ws != nil {
		_ = c.ws.Close(websocket.StatusNormalClosure, "reconnect")
	}
	c.ws = conn
	c.wsMu.Unlock()

	if c.handlers.OnAuthenticated != nil {
		c.handlers.OnAuthenticated(okMsg.ObservedCountry, okMsg.STUNPorts)
	}

	go c.readLoop(ctx, conn)
	go c.pingLoop(ctx, conn)
	return nil
}

func (c *Client) pingLoop(ctx context.Context, ws *websocket.Conn) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.wsMu.Lock()
			isCurrent := c.ws == ws
			c.wsMu.Unlock()
			if !isCurrent {
				return
			}
			pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			err := ws.Ping(pctx)
			cancel()
			if err != nil {
				_ = ws.CloseNow()
				return
			}
		}
	}
}

func (c *Client) Close() {
	c.wsMu.Lock()
	ws := c.ws
	c.wsMu.Unlock()
	if ws != nil {
		_ = ws.Close(websocket.StatusNormalClosure, "closing")
	}
}

// CloseNow immediately tears down the underlying TCP/WS socket without waiting for a 5s Close handshake
// (critical on Wi-Fi <-> LTE transitions where the old TCP path is silently blackholed).
func (c *Client) CloseNow() {
	c.wsMu.Lock()
	ws := c.ws
	c.wsMu.Unlock()
	if ws != nil {
		_ = ws.CloseNow()
	}
}

// PingNow performs an immediate WebSocket liveness probe; on timeout/error it tears down
// the half-open socket with CloseNow() so coordReconnectLoop can immediately establish a fresh link.
func (c *Client) PingNow(ctx context.Context, timeout time.Duration) bool {
	c.wsMu.Lock()
	ws := c.ws
	c.wsMu.Unlock()
	if ws == nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	err := ws.Ping(pctx)
	cancel()
	if err != nil {
		_ = ws.CloseNow()
		return false
	}
	return true
}

func (c *Client) SendWatchPeers(ctx context.Context, peerIDs []string) error {
	return c.send(ctx, map[string]any{"t": "watch_peers", "peers": peerIDs})
}

func (c *Client) SendWatchPublic(ctx context.Context, enabled bool, countries []string, limit int) error {
	msg := map[string]any{
		"t":       "watch_public",
		"enabled": enabled,
	}
	if len(countries) > 0 {
		msg["countries"] = countries
	}
	if limit > 0 {
		msg["limit"] = limit
	}
	return c.send(ctx, msg)
}

// SanitizeDisplayName strips control and HTML-escaped characters and trims to <= 32 UTF-8 runes / 96 bytes
// so the serialized PresenceDescriptor always satisfies RFC-0001 JCS & Coordinator validation.
func SanitizeDisplayName(raw string) string {
	var b strings.Builder
	runes := 0
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7F || r == '<' || r == '>' || r == '&' {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl <= 0 || runes+1 > 32 || b.Len()+rl > 96 {
			break
		}
		b.WriteRune(r)
		runes++
	}
	return strings.TrimSpace(b.String())
}

// SanitizeCountry validates a 2-letter uppercase ISO-3166 country hint.
func SanitizeCountry(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return s
}

func (c *Client) SendPresence(
	ctx context.Context,
	exitReady bool,
	publicExit bool,
	displayName string,
	natType, netKind string,
	hasIPv6, charging bool,
	loadPct, activeClients, maxClients int,
) error {
	c.presMu.Lock()
	defer c.presMu.Unlock()

	now := time.Now().Unix()
	seq := c.presSeq.Add(1)
	safeName := SanitizeDisplayName(displayName)
	// Alphabetical fields -> exact RFC 8785 JCS (display_name & public_exit omitted when empty/false for v1 compat).
	desc := struct {
		ActiveClients int    `json:"active_clients"`
		Charging      bool   `json:"charging"`
		DisplayName   string `json:"display_name,omitempty"`
		ExitReady     bool   `json:"exit_ready"`
		ExpiresAt     int64  `json:"expires_at"`
		HasIPv6       bool   `json:"has_ipv6"`
		LoadPct       int    `json:"load_pct"`
		MaxClients    int    `json:"max_clients"`
		NATType       string `json:"nat_type"`
		NetKind       string `json:"net_kind"`
		PeerID        string `json:"peer_id"`
		PublicExit    bool   `json:"public_exit,omitempty"`
		Seq           uint64 `json:"seq"`
	}{
		ActiveClients: activeClients,
		Charging:      charging,
		DisplayName:   safeName,
		ExitReady:     exitReady,
		ExpiresAt:     now + 120,
		HasIPv6:       hasIPv6,
		LoadPct:       loadPct,
		MaxClients:    maxClients,
		NATType:       natType,
		NetKind:       netKind,
		PeerID:        c.id.PeerID,
		PublicExit:    publicExit,
		Seq:           seq,
	}
	jcs, err := json.Marshal(desc)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(c.id.IKPriv, tpcrypto.PresenceSigningPayload(jcs))
	return c.send(ctx, map[string]any{
		"t":          "presence_update",
		"descriptor": json.RawMessage(jcs),
		"sig":        tpcrypto.EncodeB64(sig),
	})
}

// SendSealed encrypts inner for a peer in the Trust Store using X25519 + XChaCha20-Poly1305 and signs with Ed25519.
func (c *Client) SendSealed(ctx context.Context, targetPeerID string, inner SealedSignal) error {
	rec, ok := c.trustStore.Get(targetPeerID)
	if !ok || len(rec.EKPub) != 32 {
		return errors.New("target peer not in trust store or missing EKPub")
	}
	return c.SendSealedToKey(ctx, targetPeerID, rec.EKPub, false, inner)
}

// SendSealedToKey encrypts inner for targetPeerID using remoteEKPub.
// When includeSenderKeys is true (e.g. dialing a public exit outside the Trust Store),
// the envelope carries the sender's self-certified key bundle so the exit can verify it locally.
func (c *Client) SendSealedToKey(
	ctx context.Context,
	targetPeerID string,
	remoteEKPub []byte,
	includeSenderKeys bool,
	inner SealedSignal,
) error {
	return c.SendSealedWithOptions(ctx, targetPeerID, remoteEKPub, includeSenderKeys, false, inner)
}

// NewMsgID generates a 16-byte lowercase hex message identifier for signal_sealed envelopes.
func NewMsgID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SendSealedToKeyWithMsgID encrypts and sends inner using a caller-supplied msgIDHex
// so signal_error handlers can be registered before the message hits the wire.
func (c *Client) SendSealedToKeyWithMsgID(
	ctx context.Context,
	msgIDHex string,
	targetPeerID string,
	remoteEKPub []byte,
	includeSenderKeys bool,
	inner SealedSignal,
) error {
	return c.sendSealedInternal(ctx, msgIDHex, targetPeerID, remoteEKPub, includeSenderKeys, false, inner)
}

// SendSealedWithOptions encrypts inner for targetPeerID using remoteEKPub, optionally attaching
// self-certified sender keys and/or requesting offline mailbox queuing on the Coordinator.
func (c *Client) SendSealedWithOptions(
	ctx context.Context,
	targetPeerID string,
	remoteEKPub []byte,
	includeSenderKeys bool,
	storeIfOffline bool,
	inner SealedSignal,
) error {
	return c.sendSealedInternal(ctx, "", targetPeerID, remoteEKPub, includeSenderKeys, storeIfOffline, inner)
}

func (c *Client) sendSealedInternal(
	ctx context.Context,
	msgIDHex string,
	targetPeerID string,
	remoteEKPub []byte,
	includeSenderKeys bool,
	storeIfOffline bool,
	inner SealedSignal,
) error {
	if len(remoteEKPub) != 32 {
		return errors.New("missing 32B remote EKPub")
	}
	plain, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	nonce, ct, err := tpcrypto.SealEnvelope(c.id.EKPriv, remoteEKPub, plain)
	if err != nil {
		return err
	}
	var msgID []byte
	if msgIDHex != "" {
		msgID, err = hex.DecodeString(msgIDHex)
		if err != nil || len(msgID) != 16 {
			return errors.New("invalid msg_id")
		}
	} else {
		msgID = make([]byte, 16)
		_, _ = rand.Read(msgID)
		msgIDHex = hex.EncodeToString(msgID)
	}
	toBytes, _ := hex.DecodeString(targetPeerID)
	fromBytes, _ := hex.DecodeString(c.id.PeerID)
	sig := ed25519.Sign(c.id.IKPriv, tpcrypto.SignalSigningPayload(toBytes, fromBytes, msgID, nonce, ct))

	env := map[string]any{
		"t":          "signal_sealed",
		"to":         targetPeerID,
		"from":       c.id.PeerID,
		"msg_id":     msgIDHex,
		"nonce":      tpcrypto.EncodeB64(nonce),
		"ciphertext": tpcrypto.EncodeB64(ct),
		"sig":        tpcrypto.EncodeB64(sig),
	}
	if includeSenderKeys {
		env["from_ik_pub"] = tpcrypto.EncodeB64(c.id.IKPub)
		env["from_ek_pub"] = tpcrypto.EncodeB64(c.id.EKPub)
		env["from_ek_valid_until"] = c.id.EKValidUntil
		env["from_ek_sig"] = tpcrypto.EncodeB64(c.id.EKSig)
	}
	if storeIfOffline {
		env["store_if_offline"] = true
	}
	return c.send(ctx, env)
}

func (c *Client) SendTelemetry(
	ctx context.Context,
	targetPeerID string,
	bytesRX, bytesTX uint64,
	periodSec, rttMS, lossPct int,
	punchOK bool,
	disconnectKind string,
) error {
	seq := c.telSeq.Add(1)
	pl := struct {
		BytesRX        uint64 `json:"bytes_rx"`
		BytesTX        uint64 `json:"bytes_tx"`
		DisconnectKind string `json:"disconnect_kind"`
		LossPct        int    `json:"loss_pct"`
		PeriodSec      int    `json:"period_sec"`
		PunchOK        bool   `json:"punch_ok"`
		ReporterPeerID string `json:"reporter_peer_id"`
		RTTP50MS       int    `json:"rtt_p50_ms"`
		Seq            uint64 `json:"seq"`
		TargetPeerID   string `json:"target_peer_id"`
		WindowEnd      int64  `json:"window_end"`
	}{
		BytesRX:        bytesRX,
		BytesTX:        bytesTX,
		DisconnectKind: disconnectKind,
		LossPct:        lossPct,
		PeriodSec:      periodSec,
		PunchOK:        punchOK,
		ReporterPeerID: c.id.PeerID,
		RTTP50MS:       rttMS,
		Seq:            seq,
		TargetPeerID:   targetPeerID,
		WindowEnd:      time.Now().Unix(),
	}
	jcs, err := json.Marshal(pl)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(c.id.IKPriv, tpcrypto.TelemetrySigningPayload(jcs))
	return c.send(ctx, map[string]any{
		"t":       "telemetry_report",
		"payload": json.RawMessage(jcs),
		"sig":     tpcrypto.EncodeB64(sig),
	})
}

func (c *Client) SendThanks(ctx context.Context, targetPeerID string) error {
	seq := c.thkSeq.Add(1)
	pl := struct {
		FromPeerID   string `json:"from_peer_id"`
		Seq          uint64 `json:"seq"`
		TargetPeerID string `json:"target_peer_id"`
		TS           int64  `json:"ts"`
	}{
		FromPeerID:   c.id.PeerID,
		Seq:          seq,
		TargetPeerID: targetPeerID,
		TS:           time.Now().Unix(),
	}
	jcs, err := json.Marshal(pl)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(c.id.IKPriv, tpcrypto.ThanksSigningPayload(jcs))
	return c.send(ctx, map[string]any{
		"t":       "peer_thanks",
		"payload": json.RawMessage(jcs),
		"sig":     tpcrypto.EncodeB64(sig),
	})
}

func (c *Client) RequestPeerStats(ctx context.Context, peerIDs []string) error {
	return c.send(ctx, map[string]any{"t": "peer_stats_req", "peers": peerIDs})
}

func (c *Client) send(ctx context.Context, v any) error {
	c.wsMu.Lock()
	ws := c.ws
	c.wsMu.Unlock()
	if ws == nil {
		return errors.New("coordinator not connected")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeJSON(ctx, ws, v)
}

func writeJSON(ctx context.Context, ws *websocket.Conn, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, raw)
}

func (c *Client) readLoop(ctx context.Context, ws *websocket.Conn) {
	for {
		_, raw, err := ws.Read(ctx)
		if err != nil {
			c.wsMu.Lock()
			isCurrent := c.ws == ws
			if isCurrent {
				c.ws = nil
			}
			c.wsMu.Unlock()
			if isCurrent && c.handlers.OnDisconnected != nil {
				c.handlers.OnDisconnected(err)
			}
			return
		}
		var env struct {
			Type string `json:"t"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}
		switch env.Type {
		case "peer_roster":
			var m struct {
				Peers []json.RawMessage `json:"peers"`
			}
			if json.Unmarshal(raw, &m) == nil {
				for _, entryRaw := range m.Peers {
					if p, ok := c.parseAndVerifyPresence(entryRaw); ok && c.handlers.OnPeerOnline != nil {
						c.handlers.OnPeerOnline(p)
					}
				}
			}

		case "peer_online":
			var m struct {
				Peer json.RawMessage `json:"peer"`
			}
			if json.Unmarshal(raw, &m) == nil {
				if p, ok := c.parseAndVerifyPresence(m.Peer); ok && c.handlers.OnPeerOnline != nil {
					c.handlers.OnPeerOnline(p)
				}
			}

		case "peer_offline":
			var m struct {
				PeerID string `json:"peer_id"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(raw, &m) == nil && c.handlers.OnPeerOffline != nil {
				c.handlers.OnPeerOffline(m.PeerID, m.Reason)
			}

		case "public_roster":
			var m struct {
				Peers []json.RawMessage `json:"peers"`
			}
			if json.Unmarshal(raw, &m) == nil {
				verified := make([]PeerPresence, 0, len(m.Peers))
				for _, entryRaw := range m.Peers {
					if p, ok := c.parseAndVerifyPublicPresence(entryRaw); ok {
						verified = append(verified, p)
					}
				}
				if c.handlers.OnPublicRoster != nil {
					c.handlers.OnPublicRoster(verified)
				} else if c.handlers.OnPublicPeerOnline != nil {
					for _, p := range verified {
						c.handlers.OnPublicPeerOnline(p)
					}
				}
			}

		case "public_peer_online":
			var m struct {
				Peer json.RawMessage `json:"peer"`
			}
			if json.Unmarshal(raw, &m) == nil {
				if p, ok := c.parseAndVerifyPublicPresence(m.Peer); ok && c.handlers.OnPublicPeerOnline != nil {
					c.handlers.OnPublicPeerOnline(p)
				}
			}

		case "public_peer_offline":
			var m struct {
				PeerID string `json:"peer_id"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(raw, &m) == nil && c.handlers.OnPublicPeerOffline != nil {
				c.handlers.OnPublicPeerOffline(m.PeerID, m.Reason)
			}

		case "signal_sealed":
			c.handleSealedEnvelope(raw)

		case "signal_error":
			var m struct {
				MsgID   string `json:"msg_id"`
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if json.Unmarshal(raw, &m) == nil && m.MsgID != "" && c.handlers.OnSignalError != nil {
				c.handlers.OnSignalError(m.MsgID, m.Code, m.Message)
			}

		case "peer_thanks_received":
			var m struct {
				TotalThanks uint64 `json:"total_thanks"`
				Delta       uint64 `json:"delta"`
				FromName    string `json:"from_name"`
				FromCountry string `json:"from_country"`
				TS          int64  `json:"ts"`
			}
			if json.Unmarshal(raw, &m) == nil {
				if c.handlers.OnThanksDetail != nil {
					c.handlers.OnThanksDetail(m.TotalThanks, m.Delta, m.FromName, m.FromCountry, m.TS)
				}
				if c.handlers.OnThanksReceived != nil {
					c.handlers.OnThanksReceived(m.TotalThanks, m.Delta)
				}
			}

		case "peer_stats_resp":
			if c.handlers.OnPeerStats != nil {
				c.handlers.OnPeerStats(string(raw))
			}
		}
	}
}

func (c *Client) parseAndVerifyPresence(raw json.RawMessage) (PeerPresence, bool) {
	var e struct {
		PeerID          string          `json:"peer_id"`
		EKPub           string          `json:"ek_pub"`
		ObservedCountry string          `json:"observed_country"`
		Descriptor      json.RawMessage `json:"descriptor"`
		Sig             string          `json:"sig"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return PeerPresence{}, false
	}
	rec, ok := c.trustStore.Get(e.PeerID)
	if !ok || rec.Revoked {
		return PeerPresence{}, false
	}
	sigBytes, err := tpcrypto.DecodeB64Exact(e.Sig, ed25519.SignatureSize)
	if err != nil {
		return PeerPresence{}, false
	}
	// Zero-Trust: verify remote peer's Ed25519 signature over PresenceDescriptor locally!
	if !ed25519.Verify(rec.IKPub, tpcrypto.PresenceSigningPayload(e.Descriptor), sigBytes) {
		return PeerPresence{}, false
	}
	var desc struct {
		ActiveClients int    `json:"active_clients"`
		Charging      bool   `json:"charging"`
		DisplayName   string `json:"display_name"`
		ExitReady     bool   `json:"exit_ready"`
		HasIPv6       bool   `json:"has_ipv6"`
		LoadPct       int    `json:"load_pct"`
		MaxClients    int    `json:"max_clients"`
		NATType       string `json:"nat_type"`
		NetKind       string `json:"net_kind"`
		PublicExit    bool   `json:"public_exit"`
	}
	if err := json.Unmarshal(e.Descriptor, &desc); err != nil {
		return PeerPresence{}, false
	}
	ekBytes := rec.EKPub
	if len(ekBytes) != 32 && e.EKPub != "" {
		ekBytes, _ = tpcrypto.DecodeB64Exact(e.EKPub, 32)
	}
	return PeerPresence{
		PeerID:          e.PeerID,
		DisplayName:     SanitizeDisplayName(desc.DisplayName),
		ObservedCountry: e.ObservedCountry,
		ExitReady:       desc.ExitReady,
		PublicExit:      desc.PublicExit,
		IsPublic:        false,
		NATType:         desc.NATType,
		NetKind:         desc.NetKind,
		HasIPv6:         desc.HasIPv6,
		Charging:        desc.Charging,
		LoadPct:         desc.LoadPct,
		ActiveClients:   desc.ActiveClients,
		MaxClients:      desc.MaxClients,
		IKPub:           rec.IKPub,
		EKPub:           ekBytes,
	}, true
}

func (c *Client) parseAndVerifyPublicPresence(raw json.RawMessage) (PeerPresence, bool) {
	var e struct {
		PeerID          string          `json:"peer_id"`
		IKPub           string          `json:"ik_pub"`
		EKPub           string          `json:"ek_pub"`
		EKValidUntil    int64           `json:"ek_valid_until"`
		EKSig           string          `json:"ek_sig"`
		ObservedCountry string          `json:"observed_country"`
		Descriptor      json.RawMessage `json:"descriptor"`
		Sig             string          `json:"sig"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return PeerPresence{}, false
	}
	// Never accept self or locally revoked peers from the public catalog.
	if e.PeerID == c.id.PeerID {
		return PeerPresence{}, false
	}
	if c.trustStore.IsRevoked(e.PeerID) {
		return PeerPresence{}, false
	}
	ikBytes, err := tpcrypto.DecodeB64Exact(e.IKPub, ed25519.PublicKeySize)
	if err != nil {
		return PeerPresence{}, false
	}
	ikPub := ed25519.PublicKey(ikBytes)
	if tpcrypto.PeerIDFromIK(ikPub) != e.PeerID {
		return PeerPresence{}, false
	}
	ekBytes, err := tpcrypto.DecodeB64Exact(e.EKPub, 32)
	if err != nil || e.EKValidUntil <= time.Now().Unix() {
		return PeerPresence{}, false
	}
	ekSig, err := tpcrypto.DecodeB64Exact(e.EKSig, ed25519.SignatureSize)
	if err != nil || !tpcrypto.VerifyEKSig(ikPub, ekBytes, e.EKValidUntil, ekSig) {
		return PeerPresence{}, false
	}
	sigBytes, err := tpcrypto.DecodeB64Exact(e.Sig, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(ikPub, tpcrypto.PresenceSigningPayload(e.Descriptor), sigBytes) {
		return PeerPresence{}, false
	}
	var desc struct {
		ActiveClients int    `json:"active_clients"`
		Charging      bool   `json:"charging"`
		DisplayName   string `json:"display_name"`
		ExitReady     bool   `json:"exit_ready"`
		ExpiresAt     int64  `json:"expires_at"`
		HasIPv6       bool   `json:"has_ipv6"`
		LoadPct       int    `json:"load_pct"`
		MaxClients    int    `json:"max_clients"`
		NATType       string `json:"nat_type"`
		NetKind       string `json:"net_kind"`
		PeerID        string `json:"peer_id"`
		PublicExit    bool   `json:"public_exit"`
	}
	if err := json.Unmarshal(e.Descriptor, &desc); err != nil {
		return PeerPresence{}, false
	}
	// Zero-Trust INV-2: Coordinator CANNOT forge public_exit=true — verify inside signed descriptor!
	if desc.PeerID != e.PeerID || !desc.ExitReady || !desc.PublicExit || desc.ExpiresAt <= time.Now().Unix()-15 {
		return PeerPresence{}, false
	}
	return PeerPresence{
		PeerID:          e.PeerID,
		DisplayName:     SanitizeDisplayName(desc.DisplayName),
		ObservedCountry: e.ObservedCountry,
		ExitReady:       desc.ExitReady,
		PublicExit:      true,
		IsPublic:        true,
		NATType:         desc.NATType,
		NetKind:         desc.NetKind,
		HasIPv6:         desc.HasIPv6,
		Charging:        desc.Charging,
		LoadPct:         desc.LoadPct,
		ActiveClients:   desc.ActiveClients,
		MaxClients:      desc.MaxClients,
		IKPub:           ikPub,
		EKPub:           ekBytes,
	}, true
}

func (c *Client) handleSealedEnvelope(raw []byte) {
	var env struct {
		To               string `json:"to"`
		From             string `json:"from"`
		MsgID            string `json:"msg_id"`
		Nonce            string `json:"nonce"`
		Ciphertext       string `json:"ciphertext"`
		Sig              string `json:"sig"`
		FromIKPub        string `json:"from_ik_pub"`
		FromEKPub        string `json:"from_ek_pub"`
		FromEKValidUntil int64  `json:"from_ek_valid_until"`
		FromEKSig        string `json:"from_ek_sig"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.To != c.id.PeerID {
		return
	}

	var senderIK ed25519.PublicKey
	var senderEK []byte
	var isTrusted bool
	var verifiedSender *SenderKeys

	if c.trustStore.IsRevoked(env.From) {
		return
	}
	if rec, ok := c.trustStore.Get(env.From); ok {
		if rec.Revoked || len(rec.EKPub) != 32 {
			return
		}
		senderIK = rec.IKPub
		senderEK = rec.EKPub
		isTrusted = true
		ekSigBytes, _ := tpcrypto.DecodeB64Var(rec.EKSigB64)
		verifiedSender = &SenderKeys{
			PeerID:       env.From,
			IKPub:        rec.IKPub,
			EKPub:        rec.EKPub,
			EKValidUntil: rec.EKValidUntil,
			EKSig:        ekSigBytes,
		}
	} else if env.FromIKPub != "" && env.FromEKPub != "" && env.FromEKSig != "" {
		// Self-certified sender keys from a public client OR a friend accepting an invite link.
		allowPublic := c.handlers.AllowPublicOffers != nil && c.handlers.AllowPublicOffers()
		allowFriend := c.handlers.AllowFriendAccepts != nil && c.handlers.AllowFriendAccepts()
		if !allowPublic && !allowFriend {
			return
		}
		ikBytes, err1 := tpcrypto.DecodeB64Exact(env.FromIKPub, ed25519.PublicKeySize)
		ekBytes, err2 := tpcrypto.DecodeB64Exact(env.FromEKPub, 32)
		ekSig, err3 := tpcrypto.DecodeB64Exact(env.FromEKSig, ed25519.SignatureSize)
		if err1 != nil || err2 != nil || err3 != nil || env.FromEKValidUntil <= time.Now().Unix() {
			return
		}
		ikPub := ed25519.PublicKey(ikBytes)
		if tpcrypto.PeerIDFromIK(ikPub) != env.From || !tpcrypto.VerifyEKSig(ikPub, ekBytes, env.FromEKValidUntil, ekSig) {
			return
		}
		senderIK = ikPub
		senderEK = ekBytes
		verifiedSender = &SenderKeys{
			PeerID:       env.From,
			IKPub:        ikPub,
			EKPub:        ekBytes,
			EKValidUntil: env.FromEKValidUntil,
			EKSig:        ekSig,
		}
	} else if c.handlers.LookupPublicPeer != nil {
		// Receiving dial_answer back from a verified public exit node we dialed.
		if pub, ok := c.handlers.LookupPublicPeer(env.From); ok && len(pub.IKPub) == ed25519.PublicKeySize && len(pub.EKPub) == 32 {
			senderIK = pub.IKPub
			senderEK = pub.EKPub
		} else {
			return
		}
	} else {
		return
	}

	toBytes, err1 := hex.DecodeString(env.To)
	fromBytes, err2 := hex.DecodeString(env.From)
	msgIDBytes, err3 := hex.DecodeString(env.MsgID)
	nonceBytes, err4 := tpcrypto.DecodeB64Exact(env.Nonce, 24)
	ctBytes, err5 := tpcrypto.DecodeB64Var(env.Ciphertext)
	sigBytes, err6 := tpcrypto.DecodeB64Exact(env.Sig, ed25519.SignatureSize)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
		return
	}
	// Verify sender's Ed25519 signature locally (Zero-Trust against Coordinator MITM!).
	if !ed25519.Verify(senderIK, tpcrypto.SignalSigningPayload(toBytes, fromBytes, msgIDBytes, nonceBytes, ctBytes), sigBytes) {
		return
	}

	plain, err := tpcrypto.OpenEnvelope(c.id.EKPriv, senderEK, nonceBytes, ctBytes)
	if err != nil {
		return
	}
	var inner SealedSignal
	if err := json.Unmarshal(plain, &inner); err != nil {
		return
	}
	switch inner.Kind {
	case "dial_offer":
		if isTrusted {
			if c.handlers.OnDialOffer != nil {
				go c.handlers.OnDialOffer(env.From, inner)
			}
		} else if verifiedSender != nil && c.handlers.AllowPublicOffers != nil && c.handlers.AllowPublicOffers() && c.handlers.OnPublicDialOffer != nil {
			go c.handlers.OnPublicDialOffer(*verifiedSender, inner)
		}
	case "dial_answer":
		if c.handlers.OnDialAnswer != nil {
			go c.handlers.OnDialAnswer(env.From, inner)
		}
	case "friend_accept":
		if verifiedSender != nil && c.handlers.OnFriendAccept != nil {
			go c.handlers.OnFriendAccept(*verifiedSender, inner)
		}
	case "friend_ack":
		if isTrusted && c.handlers.OnFriendAck != nil {
			go c.handlers.OnFriendAck(env.From, inner)
		}
	}
}
