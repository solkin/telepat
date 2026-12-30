package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/coder/websocket"

	"telepat/coordinator/internal/protocol"
	"telepat/coordinator/internal/store"
)

type session struct {
	peerID       string
	ikPub        ed25519.PublicKey
	ikPubB64     string
	ekPubB64     string
	ekValidUntil int64
	ekSigB64     string
	country      string
	conn         *websocket.Conn
	cancel       context.CancelFunc
	sendCh       chan []byte
	closeOnce    sync.Once

	// Protected by hub.mu:
	watching        map[string]struct{}
	publicWatch     bool
	publicCountries map[string]struct{}
	publicLimit     int

	// Accessed only by session's read loop goroutine:
	seenMsgIDs  map[string]struct{}
	seenRing    [signalReplayCap]string
	seenRingIdx int
}

func (s *session) isDuplicateMsgID(id string) bool {
	if _, exists := s.seenMsgIDs[id]; exists {
		return true
	}
	if old := s.seenRing[s.seenRingIdx]; old != "" {
		delete(s.seenMsgIDs, old)
	}
	s.seenRing[s.seenRingIdx] = id
	s.seenRingIdx = (s.seenRingIdx + 1) % signalReplayCap
	s.seenMsgIDs[id] = struct{}{}
	return false
}

func (s *session) sendJSON(v any) bool {
	data, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return s.sendRaw(data)
}

func (s *session) sendRaw(data []byte) bool {
	select {
	case s.sendCh <- data:
		return true
	default:
		// Slow consumer: drop & disconnect rather than stalling Hub or other peers.
		s.closeWith(CloseSlowConsumer, "slow consumer")
		return false
	}
}

func (s *session) closeWith(code websocket.StatusCode, reason string) {
	s.closeOnce.Do(func() {
		// Send the WebSocket Close frame BEFORE cancelling ctx so coder/websocket
		// delivers the exact status code (4001/4003/4008) instead of tearing down
		// the TCP socket with a raw EOF. Run asynchronously so Hub callers never block.
		go func() {
			_ = s.conn.Close(code, reason)
			s.cancel()
		}()
	})
}

func (h *Hub) handleConnection(parentCtx context.Context, conn *websocket.Conn, country string, clientIP netip.Addr) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	// Phase 1: Ed25519 Challenge-Response Authentication.
	authCtx, authCancel := context.WithTimeout(ctx, h.opts.AuthTimeout)
	sess, err := h.authenticate(authCtx, conn, cancel, country)
	authCancel()
	if err != nil {
		h.logger.Debug("ws auth failed", "ip", clientIP.String(), "err", err)
		return
	}

	// Enqueue auth_ok BEFORE registering in Hub so FIFO guarantees auth_ok is
	// always the very first message written to the peer, ahead of any routed signals.
	sess.sendJSON(protocol.AuthOK{
		Type:            protocol.TypeAuthOK,
		PeerID:          sess.peerID,
		ObservedCountry: sess.country,
		STUNPorts:       h.opts.STUNPorts,
		ServerTimeMS:    h.nowFn().UnixMilli(),
	})

	h.registerSession(sess)
	defer h.unregisterSession(sess)

	// Deliver any offline E2E envelopes queued while this peer was away (e.g. mutual friend_accept).
	if h.store != nil {
		if queued := h.store.DrainMailbox(sess.peerID); len(queued) > 0 {
			for _, env := range queued {
				sess.sendJSON(env)
			}
			h.logger.Debug("delivered offline mailbox", "peer_id", sess.peerID[:12], "count", len(queued))
		}
	}

	h.logger.Info("peer authenticated", "peer_id", sess.peerID[:12], "country", sess.country)

	// Start dedicated write pump goroutine.
	var writeWG sync.WaitGroup
	writeWG.Add(1)
	go func() {
		defer writeWG.Done()
		h.writePump(ctx, sess)
	}()

	// Read loop.
	h.readPump(ctx, sess)

	// Cleanly stop write pump.
	cancel()
	writeWG.Wait()
	h.logger.Info("peer disconnected", "peer_id", sess.peerID[:12])
}

func (h *Hub) authenticate(
	ctx context.Context,
	conn *websocket.Conn,
	sessionCancel context.CancelFunc,
	country string,
) (*session, error) {
	challenge := make([]byte, protocol.ChallengeBytes)
	if _, err := rand.Read(challenge); err != nil {
		_ = conn.Close(websocket.StatusInternalError, "rng failure")
		return nil, err
	}
	serverTS := h.nowFn().Unix()

	chalMsg := protocol.AuthChallenge{
		Type:   protocol.TypeAuthChallenge,
		Nonce:  protocol.EncodeB64(challenge),
		TS:     serverTS,
		Domain: h.opts.CoordDomain,
	}
	chalBytes, err := json.Marshal(chalMsg)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "marshal error")
		return nil, err
	}
	if err := conn.Write(ctx, websocket.MessageText, chalBytes); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "write challenge failed")
		return nil, err
	}

	msgType, raw, err := conn.Read(ctx)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "auth timeout or read error")
		return nil, err
	}
	if msgType != websocket.MessageText {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_frame", "expected text frame")
		return nil, errors.New("non-text auth frame")
	}

	var resp protocol.AuthResponse
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Type != protocol.TypeAuthResponse {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_auth_msg", "expected auth_response")
		return nil, errors.New("malformed auth_response")
	}
	if resp.ProtoVer != protocol.ProtocolVersion {
		h.sendAuthErrorAndClose(ctx, conn, "unsupported_version", "unsupported proto_ver")
		return nil, errors.New("unsupported proto_ver")
	}

	ikPubBytes, err := protocol.DecodeB64Exact(resp.IKPub, ed25519.PublicKeySize)
	if err != nil {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_ik_pub", "invalid ik_pub")
		return nil, err
	}
	ikPub := ed25519.PublicKey(ikPubBytes)

	ekPubBytes, err := protocol.DecodeB64Exact(resp.EKPub, protocol.X25519KeySize)
	if err != nil {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_ek_pub", "invalid ek_pub")
		return nil, err
	}
	if resp.EKValidUntil <= h.nowFn().Unix() {
		h.sendAuthErrorAndClose(ctx, conn, "ek_expired", "ek_valid_until must be in the future")
		return nil, errors.New("ek expired")
	}
	ekSigBytes, err := protocol.DecodeB64Exact(resp.EKSig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifyEKSig(ikPub, ekPubBytes, resp.EKValidUntil, ekSigBytes) {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_ek_sig", "ek_sig verification failed")
		return nil, errors.New("invalid ek_sig")
	}

	authSigBytes, err := protocol.DecodeB64Exact(resp.AuthSig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifyAuthSig(ikPub, challenge, serverTS, h.opts.CoordDomain, authSigBytes) {
		h.sendAuthErrorAndClose(ctx, conn, "invalid_auth_sig", "auth_sig verification failed")
		return nil, errors.New("invalid auth_sig")
	}

	// Admission control: must be allowlisted (and not revoked), present a valid one-time invite,
	// or be admitted under OpenRegistration mode.
	rec, err := h.store.AuthorizeOrRedeemWithMode(
		ikPub,
		resp.EKPub,
		resp.EKValidUntil,
		resp.EKSig,
		resp.CoordInvite,
		h.opts.OpenRegistration,
	)
	if err != nil {
		code := "unauthorized"
		switch {
		case errors.Is(err, store.ErrPeerRevoked):
			code = "revoked"
		case errors.Is(err, store.ErrInviteInvalid), errors.Is(err, store.ErrInviteExpired):
			code = "invalid_invite"
		}
		h.sendAuthErrorAndClose(ctx, conn, code, "peer authorization rejected")
		return nil, err
	}

	return &session{
		peerID:       rec.PeerID,
		ikPub:        ikPub,
		ikPubB64:     resp.IKPub,
		ekPubB64:     resp.EKPub,
		ekValidUntil: resp.EKValidUntil,
		ekSigB64:     resp.EKSig,
		country:      country,
		conn:         conn,
		cancel:       sessionCancel,
		sendCh:       make(chan []byte, defaultSendQueueSize),
		seenMsgIDs:   make(map[string]struct{}, signalReplayCap),
	}, nil
}

func (h *Hub) sendAuthErrorAndClose(ctx context.Context, conn *websocket.Conn, code, msg string) {
	b, err := json.Marshal(protocol.ErrorMessage{
		Type:    protocol.TypeAuthError,
		Code:    code,
		Message: msg,
	})
	if err == nil {
		wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = conn.Write(wctx, websocket.MessageText, b)
		cancel()
	}
	_ = conn.Close(websocket.StatusPolicyViolation, code)
}

func (h *Hub) readPump(ctx context.Context, sess *session) {
	for {
		msgType, raw, err := sess.conn.Read(ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageText {
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    "invalid_frame",
				Message: "binary frames are not permitted on control plane",
			})
			continue
		}

		var env protocol.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    "invalid_json",
				Message: "malformed JSON message",
			})
			continue
		}

		switch env.Type {
		case protocol.TypeWatchPeers:
			var m protocol.WatchPeers
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handleWatchPeers(sess, m)

		case protocol.TypeWatchPublic:
			var m protocol.WatchPublic
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handleWatchPublic(sess, m)

		case protocol.TypePresenceUpdate:
			var m protocol.PresenceUpdate
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handlePresenceUpdate(sess, m)

		case protocol.TypeSignalSealed:
			var m protocol.SignalSealed
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handleSignalSealed(sess, m)

		case protocol.TypeTelemetryReport:
			var m protocol.TelemetryReport
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handleTelemetryReport(sess, m)

		case protocol.TypePeerStatsReq:
			var m protocol.PeerStatsReq
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handlePeerStatsReq(sess, m)

		case protocol.TypePeerThanks:
			var m protocol.PeerThanks
			if err := json.Unmarshal(raw, &m); err != nil {
				sess.sendJSON(protocol.ErrorMessage{Type: protocol.TypeError, Code: "invalid_json"})
				continue
			}
			h.handlePeerThanks(sess, m)

		default:
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    "unknown_type",
				Message: "unsupported message type",
			})
		}
	}
}

func (h *Hub) writePump(ctx context.Context, sess *session) {
	pingTicker := time.NewTicker(30 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case payload := <-sess.sendCh:
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := sess.conn.Write(wctx, websocket.MessageText, payload)
			cancel()
			if err != nil {
				sess.closeWith(websocket.StatusGoingAway, "write failed")
				return
			}
		case <-pingTicker.C:
			pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := sess.conn.Ping(pctx)
			cancel()
			if err != nil {
				sess.closeWith(websocket.StatusGoingAway, "ping timeout")
				return
			}
		}
	}
}
