package hub

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"telepat/coordinator/internal/geoip"
	"telepat/coordinator/internal/protocol"
	"telepat/coordinator/internal/ratelimit"
	"telepat/coordinator/internal/stats"
	"telepat/coordinator/internal/store"
)

const (
	// CloseReplaced indicates the same PeerID opened a newer WSS session.
	CloseReplaced websocket.StatusCode = 4001
	// CloseRevoked indicates the peer was revoked from the allowlist.
	CloseRevoked websocket.StatusCode = 4003
	// CloseSlowConsumer indicates the peer failed to drain outbound messages.
	CloseSlowConsumer websocket.StatusCode = 4008

	defaultSendQueueSize = 32
	signalReplayCap      = 64
)

// Options configures Hub behavior and limits.
type Options struct {
	CoordDomain       string
	STUNPorts         []int
	TrustedProxyCIDRs []netip.Prefix
	MaxConnections    int
	AuthTimeout        time.Duration
	OpenRegistration   bool
	DisablePublicExits bool    // When true, watch_public catalog is disabled server-wide
	SignalRatePerMin   float64 // Default: 30/min (supports mobile failover + Dual-Mode bursts)
	SignalBurst        int     // Default: 20
	PresenceSweepInt  time.Duration
	StatsTickInt      time.Duration // Default: 30s server-observed uptime sampling
	StatsSaveInt      time.Duration // Default: 60s anonymized snapshot flush
	Stats             *stats.Tracker
	NowFn             func() time.Time
}

type presenceState struct {
	entry     protocol.PeerPresenceEntry
	expiresAt int64
}

type seqState struct {
	lastSeq       uint64
	lastExpiresAt int64
}

// Hub coordinates authenticated WebSocket sessions, signed presence descriptors,
// privacy-preserving watch lists, and E2E-encrypted signal_sealed routing.
// Per INV-1, Hub NEVER accepts or relays data-plane traffic.
type Hub struct {
	opts      Options
	store     *store.Store
	geo       *geoip.Resolver
	stats     *stats.Tracker
	logger    *slog.Logger
	nowFn      func() time.Time
	sigLimit   *ratelimit.Limiter
	presLimit  *ratelimit.Limiter
	telLimit   *ratelimit.Limiter
	statsLimit *ratelimit.Limiter
	connLimit  *ratelimit.Limiter

	activeConns atomic.Int64

	mu             sync.RWMutex
	sessions       map[string]*session              // peerID -> active session
	presence       map[string]*presenceState        // peerID -> current valid presence
	seqTrack       map[string]seqState              // peerID -> anti-replay seq tracking
	watchers       map[string]map[*session]struct{} // targetPeerID -> set of watching sessions
	publicWatchers map[*session]struct{}            // sessions subscribed via watch_public
}

// New creates a new Coordinator Hub.
func New(st *store.Store, geo *geoip.Resolver, logger *slog.Logger, opts Options) *Hub {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.CoordDomain == "" {
		opts.CoordDomain = "localhost"
	}
	if opts.MaxConnections < 1 {
		opts.MaxConnections = 4096
	}
	if opts.AuthTimeout <= 0 {
		opts.AuthTimeout = 10 * time.Second
	}
	if opts.SignalRatePerMin <= 0 {
		opts.SignalRatePerMin = 30
	}
	if opts.SignalBurst < 1 {
		opts.SignalBurst = 20
	}
	if opts.PresenceSweepInt <= 0 {
		opts.PresenceSweepInt = 10 * time.Second
	}
	if opts.StatsTickInt <= 0 {
		opts.StatsTickInt = 30 * time.Second
	}
	if opts.StatsSaveInt <= 0 {
		opts.StatsSaveInt = 60 * time.Second
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	tracker := opts.Stats
	if tracker == nil {
		tracker, _ = stats.New(stats.Options{NowFn: nowFn})
	}

	sigLim := ratelimit.New(opts.SignalRatePerMin/60.0, opts.SignalBurst, 16384, 10*time.Minute)
	sigLim.SetClock(nowFn)
	presLim := ratelimit.New(10.0/60.0, 10, 16384, 10*time.Minute)
	presLim.SetClock(nowFn)
	telLim := ratelimit.New(20.0/60.0, 10, 16384, 10*time.Minute)
	telLim.SetClock(nowFn)
	statsLim := ratelimit.New(20.0/60.0, 10, 16384, 10*time.Minute)
	statsLim.SetClock(nowFn)
	connLim := ratelimit.New(2.0, 20, 32768, 5*time.Minute)
	connLim.SetClock(nowFn)

	return &Hub{
		opts:       opts,
		store:      st,
		geo:        geo,
		stats:      tracker,
		logger:     logger,
		nowFn:      nowFn,
		sigLimit:   sigLim,
		presLimit:  presLim,
		telLimit:   telLim,
		statsLimit: statsLim,
		connLimit:  connLim,
		sessions:       make(map[string]*session),
		presence:       make(map[string]*presenceState),
		seqTrack:       make(map[string]seqState),
		watchers:       make(map[string]map[*session]struct{}),
		publicWatchers: make(map[*session]struct{}),
	}
}

// Stats returns the Hub's Zero-Trust peer quality tracker.
func (h *Hub) Stats() *stats.Tracker {
	return h.stats
}

// RunBackground runs periodic presence expiry sweeping, uptime sampling, snapshot flush,
// and rate-limiter cleanup until ctx is done.
func (h *Hub) RunBackground(ctx context.Context) {
	presenceTicker := time.NewTicker(h.opts.PresenceSweepInt)
	statsTick := time.NewTicker(h.opts.StatsTickInt)
	statsSave := time.NewTicker(h.opts.StatsSaveInt)
	sweepTicker := time.NewTicker(2 * time.Minute)
	defer presenceTicker.Stop()
	defer statsTick.Stop()
	defer statsSave.Stop()
	defer sweepTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			h.CloseAll(websocket.StatusGoingAway, "server shutting down")
			if h.stats != nil {
				if err := h.stats.SaveSnapshot(); err != nil {
					h.logger.Warn("save stats snapshot on shutdown failed", "err", err)
				}
			}
			return
		case <-presenceTicker.C:
			h.SweepExpiredPresence()
		case <-statsTick.C:
			h.SampleAvailability()
		case <-statsSave.C:
			if h.stats != nil {
				if err := h.stats.SaveSnapshot(); err != nil {
					h.logger.Warn("save stats snapshot failed", "err", err)
				}
			}
		case <-sweepTicker.C:
			h.sigLimit.Sweep()
			h.presLimit.Sweep()
			h.telLimit.Sweep()
			h.statsLimit.Sweep()
			h.connLimit.Sweep()
			if h.store != nil {
				h.store.PruneExpiredMailbox()
			}
		}
	}
}

// SampleAvailability records a ground-truth server-observed availability tick for all allowlisted peers.
func (h *Hub) SampleAvailability() {
	if h.stats == nil {
		return
	}
	peers := h.store.ListPeers()
	known := make([]string, 0, len(peers))
	for _, p := range peers {
		if !p.Revoked {
			known = append(known, p.PeerID)
		}
	}

	now := h.nowFn().Unix()
	exitReady := make(map[string]bool)
	h.mu.RLock()
	for pid, ps := range h.presence {
		if ps.expiresAt > now && ps.entry.Descriptor.ExitReady {
			exitReady[pid] = true
		}
	}
	h.mu.RUnlock()

	h.stats.RecordAvailabilityTick(known, exitReady)
}

// ServeWS is the HTTP handler for GET /v1/ws.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	clientIP := geoip.ExtractClientIP(r, h.opts.TrustedProxyCIDRs)
	if clientIP.IsValid() && !h.connLimit.Allow(clientIP.String()) {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	if h.activeConns.Add(1) > int64(h.opts.MaxConnections) {
		h.activeConns.Add(-1)
		http.Error(w, "server at capacity", http.StatusServiceUnavailable)
		return
	}
	defer h.activeConns.Add(-1)

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Auth is cryptographic Ed25519 challenge-response (never cookies),
		// and native mobile/CLI clients do not send browser Origin headers.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(protocol.MaxWSMessageBytes)

	country := h.geo.LookupCountry(clientIP)
	h.handleConnection(r.Context(), conn, country, clientIP)
}

// OnlineCount returns the number of currently authenticated peer sessions.
func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.sessions)
}

// PublicExitCount returns the number of currently active opt-in public exit nodes.
func (h *Hub) PublicExitCount() int {
	if h.opts.DisablePublicExits {
		return 0
	}
	now := h.nowFn().Unix()
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := 0
	for _, ps := range h.presence {
		if h.isPubliclyDiscoverableLocked(ps, now) {
			n++
		}
	}
	return n
}

func (h *Hub) isPubliclyDiscoverableLocked(ps *presenceState, now int64) bool {
	if h.opts.DisablePublicExits || ps == nil {
		return false
	}
	return ps.expiresAt > now && ps.entry.Descriptor.ExitReady && ps.entry.Descriptor.PublicExit
}

func matchesPublicFilterLocked(sess *session, country string) bool {
	if len(sess.publicCountries) == 0 {
		return true
	}
	_, ok := sess.publicCountries[country]
	return ok
}

func publicPresenceChanged(prev, next protocol.PeerPresenceEntry) bool {
	if prev.ObservedCountry != next.ObservedCountry ||
		prev.Descriptor.DisplayName != next.Descriptor.DisplayName ||
		prev.Descriptor.ExitReady != next.Descriptor.ExitReady ||
		prev.Descriptor.PublicExit != next.Descriptor.PublicExit ||
		prev.Descriptor.NATType != next.Descriptor.NATType ||
		prev.Descriptor.NetKind != next.Descriptor.NetKind ||
		prev.Descriptor.HasIPv6 != next.Descriptor.HasIPv6 ||
		prev.Descriptor.Charging != next.Descriptor.Charging ||
		prev.Descriptor.ActiveClients != next.Descriptor.ActiveClients ||
		prev.Descriptor.MaxClients != next.Descriptor.MaxClients ||
		prev.EKPub != next.EKPub {
		return true
	}
	diff := prev.Descriptor.LoadPct - next.Descriptor.LoadPct
	if diff < 0 {
		diff = -diff
	}
	return diff >= 10
}

// KickPeer terminates an active session for peerID (e.g. immediately upon revocation).
func (h *Hub) KickPeer(peerID string, code websocket.StatusCode, reason string) {
	h.mu.RLock()
	sess := h.sessions[peerID]
	h.mu.RUnlock()
	if sess != nil {
		sess.closeWith(code, reason)
	}
}

// CloseAll gracefully closes all active peer sessions.
func (h *Hub) CloseAll(code websocket.StatusCode, reason string) {
	h.mu.RLock()
	all := make([]*session, 0, len(h.sessions))
	for _, s := range h.sessions {
		all = append(all, s)
	}
	h.mu.RUnlock()
	for _, s := range all {
		s.closeWith(code, reason)
	}
}

func (h *Hub) registerSession(sess *session) (replaced *session) {
	h.mu.Lock()
	replaced = h.sessions[sess.peerID]
	h.sessions[sess.peerID] = sess
	h.mu.Unlock()
	if replaced != nil {
		replaced.closeWith(CloseReplaced, "replaced by new session")
	}
	return replaced
}

func (h *Hub) unregisterSession(sess *session) {
	var notifyTargets []*session
	var publicOfflineTargets []*session
	var peerID string

	h.mu.Lock()
	// Remove this session from all watch lists and public watch subscriptions.
	for target := range sess.watching {
		if set := h.watchers[target]; set != nil {
			delete(set, sess)
			if len(set) == 0 {
				delete(h.watchers, target)
			}
		}
	}
	sess.watching = nil
	delete(h.publicWatchers, sess)
	sess.publicWatch = false
	sess.publicCountries = nil

	// Only clear active session/presence if this exact session is still the registered one.
	var wasExitReady bool
	if h.sessions[sess.peerID] == sess {
		delete(h.sessions, sess.peerID)
		ps, hadPresence := h.presence[sess.peerID]
		delete(h.presence, sess.peerID)
		if hadPresence {
			wasExitReady = ps.entry.Descriptor.ExitReady
			peerID = sess.peerID
			for w := range h.watchers[sess.peerID] {
				notifyTargets = append(notifyTargets, w)
			}
			if !h.opts.DisablePublicExits && ps.entry.Descriptor.ExitReady && ps.entry.Descriptor.PublicExit {
				for w := range h.publicWatchers {
					if w != sess && matchesPublicFilterLocked(w, ps.entry.ObservedCountry) {
						publicOfflineTargets = append(publicOfflineTargets, w)
					}
				}
			}
		}
	}
	h.mu.Unlock()

	if wasExitReady && h.stats != nil {
		// Disconnected while still advertising exit_ready=true -> ungraceful flap.
		h.stats.RecordFlap(peerID)
	}

	if len(notifyTargets) > 0 {
		h.broadcastJSON(notifyTargets, protocol.PeerOffline{
			Type:   protocol.TypePeerOffline,
			PeerID: peerID,
			Reason: "disconnected",
		})
	}
	if len(publicOfflineTargets) > 0 {
		h.broadcastJSON(publicOfflineTargets, protocol.PublicPeerOffline{
			Type:   protocol.TypePublicPeerOffline,
			PeerID: peerID,
			Reason: "disconnected",
		})
	}
}

func (h *Hub) handleWatchPeers(sess *session, msg protocol.WatchPeers) {
	if len(msg.Peers) > protocol.MaxWatchPeers {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "watch_limit_exceeded",
			Message: "watch_peers exceeds maximum allowed entries",
		})
		return
	}

	cleaned := make(map[string]struct{}, len(msg.Peers))
	for _, id := range msg.Peers {
		if id == sess.peerID {
			continue // Ignore self-watch
		}
		if _, err := protocol.ValidatePeerID(id); err != nil {
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    "invalid_peer_id",
				Message: "watch_peers contains malformed peer_id",
			})
			return
		}
		cleaned[id] = struct{}{}
	}

	now := h.nowFn().Unix()
	roster := make([]protocol.PeerPresenceEntry, 0, len(cleaned))

	h.mu.Lock()
	// Replace previous subscriptions cleanly.
	for oldTarget := range sess.watching {
		if set := h.watchers[oldTarget]; set != nil {
			delete(set, sess)
			if len(set) == 0 {
				delete(h.watchers, oldTarget)
			}
		}
	}
	sess.watching = cleaned
	for target := range cleaned {
		set := h.watchers[target]
		if set == nil {
			set = make(map[*session]struct{})
			h.watchers[target] = set
		}
		set[sess] = struct{}{}

		if ps, ok := h.presence[target]; ok && ps.expiresAt > now {
			roster = append(roster, ps.entry)
		}
	}
	h.mu.Unlock()

	sess.sendJSON(protocol.PeerRoster{
		Type:  protocol.TypePeerRoster,
		Peers: roster,
	})
}

func (h *Hub) handleWatchPublic(sess *session, msg protocol.WatchPublic) {
	if !msg.Enabled || h.opts.DisablePublicExits {
		h.mu.Lock()
		delete(h.publicWatchers, sess)
		sess.publicWatch = false
		sess.publicCountries = nil
		sess.publicLimit = 0
		h.mu.Unlock()
		sess.sendJSON(protocol.PublicRoster{
			Type:  protocol.TypePublicRoster,
			Peers: []protocol.PeerPresenceEntry{},
		})
		return
	}

	if len(msg.Countries) > protocol.MaxPublicCountryFilter {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "watch_public_limit_exceeded",
			Message: "watch_public countries filter exceeds maximum allowed entries",
		})
		return
	}

	var filter map[string]struct{}
	if len(msg.Countries) > 0 {
		filter = make(map[string]struct{}, len(msg.Countries))
		for _, c := range msg.Countries {
			cc := strings.ToUpper(strings.TrimSpace(c))
			if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
				sess.sendJSON(protocol.ErrorMessage{
					Type:    protocol.TypeError,
					Code:    "invalid_country",
					Message: "watch_public country codes must be 2 ASCII letters",
				})
				return
			}
			filter[cc] = struct{}{}
		}
	}

	limit := msg.Limit
	if limit <= 0 || limit > protocol.MaxPublicRosterPeers {
		limit = protocol.MaxPublicRosterPeers
	}

	now := h.nowFn().Unix()
	roster := make([]protocol.PeerPresenceEntry, 0, 16)

	h.mu.Lock()
	sess.publicWatch = true
	sess.publicCountries = filter
	sess.publicLimit = limit
	h.publicWatchers[sess] = struct{}{}

	for pid, ps := range h.presence {
		if pid == sess.peerID {
			continue
		}
		if !h.isPubliclyDiscoverableLocked(ps, now) {
			continue
		}
		if !matchesPublicFilterLocked(sess, ps.entry.ObservedCountry) {
			continue
		}
		roster = append(roster, ps.entry)
	}
	h.mu.Unlock()

	sort.Slice(roster, func(i, j int) bool {
		if roster[i].Descriptor.LoadPct != roster[j].Descriptor.LoadPct {
			return roster[i].Descriptor.LoadPct < roster[j].Descriptor.LoadPct
		}
		if roster[i].Descriptor.HasIPv6 != roster[j].Descriptor.HasIPv6 {
			return roster[i].Descriptor.HasIPv6
		}
		return roster[i].PeerID < roster[j].PeerID
	})
	if len(roster) > limit {
		roster = roster[:limit]
	}

	sess.sendJSON(protocol.PublicRoster{
		Type:  protocol.TypePublicRoster,
		Peers: roster,
	})
}

func (h *Hub) handlePresenceUpdate(sess *session, msg protocol.PresenceUpdate) {
	if !h.presLimit.Allow(sess.peerID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "rate_limited",
			Message: "presence_update rate limit exceeded",
		})
		return
	}

	now := h.nowFn().Unix()
	if err := msg.Descriptor.Validate(sess.peerID, now); err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_presence",
			Message: err.Error(),
		})
		return
	}

	sigBytes, err := protocol.DecodeB64Exact(msg.Sig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifyPresenceSig(sess.ikPub, msg.Descriptor, sigBytes) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_signature",
			Message: "presence signature verification failed",
		})
		return
	}

	entry := protocol.PeerPresenceEntry{
		PeerID:          sess.peerID,
		IKPub:           sess.ikPubB64,
		EKPub:           sess.ekPubB64,
		EKValidUntil:    sess.ekValidUntil,
		EKSig:           sess.ekSigB64,
		ObservedCountry: sess.country,
		Descriptor:      msg.Descriptor,
		Sig:             msg.Sig,
	}

	var notifyTargets []*session
	var publicOnlineTargets []*session
	var publicOfflineTargets []*session
	var publicOfflineReason string

	h.mu.Lock()
	// Anti-replay: require strictly monotonic seq while previous descriptor is unexpired.
	if prev, ok := h.seqTrack[sess.peerID]; ok && prev.lastExpiresAt > now && msg.Descriptor.Seq <= prev.lastSeq {
		h.mu.Unlock()
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "stale_seq",
			Message: "presence seq must be strictly increasing",
		})
		return
	}

	if h.sessions[sess.peerID] != sess {
		h.mu.Unlock()
		return
	}

	prevPS := h.presence[sess.peerID]
	wasPublic := h.isPubliclyDiscoverableLocked(prevPS, now)

	h.seqTrack[sess.peerID] = seqState{
		lastSeq:       msg.Descriptor.Seq,
		lastExpiresAt: msg.Descriptor.ExpiresAt,
	}
	nextPS := &presenceState{
		entry:     entry,
		expiresAt: msg.Descriptor.ExpiresAt,
	}
	h.presence[sess.peerID] = nextPS

	for w := range h.watchers[sess.peerID] {
		if w != sess {
			notifyTargets = append(notifyTargets, w)
		}
	}

	isPublic := h.isPubliclyDiscoverableLocked(nextPS, now)
	switch {
	case isPublic && (!wasPublic || publicPresenceChanged(prevPS.entry, entry)):
		for w := range h.publicWatchers {
			if w != sess && matchesPublicFilterLocked(w, entry.ObservedCountry) {
				publicOnlineTargets = append(publicOnlineTargets, w)
			}
		}
	case wasPublic && !isPublic:
		if msg.Descriptor.ExitReady {
			publicOfflineReason = "public_disabled"
		} else {
			publicOfflineReason = "exit_disabled"
		}
		for w := range h.publicWatchers {
			if w != sess && matchesPublicFilterLocked(w, prevPS.entry.ObservedCountry) {
				publicOfflineTargets = append(publicOfflineTargets, w)
			}
		}
	}
	h.mu.Unlock()

	if wasPublic != isPublic {
		h.logger.Info("peer public exit state changed",
			"peer_id", sess.peerID[:12],
			"country", sess.country,
			"public_exit", isPublic,
			"nat_type", msg.Descriptor.NATType,
		)
	}

	if len(notifyTargets) > 0 {
		h.broadcastJSON(notifyTargets, protocol.PeerOnline{
			Type: protocol.TypePeerOnline,
			Peer: entry,
		})
	}
	if len(publicOnlineTargets) > 0 {
		h.broadcastJSON(publicOnlineTargets, protocol.PublicPeerOnline{
			Type: protocol.TypePublicPeerOnline,
			Peer: entry,
		})
	}
	if len(publicOfflineTargets) > 0 {
		h.broadcastJSON(publicOfflineTargets, protocol.PublicPeerOffline{
			Type:   protocol.TypePublicPeerOffline,
			PeerID: sess.peerID,
			Reason: publicOfflineReason,
		})
	}
}

func (h *Hub) handleSignalSealed(sess *session, msg protocol.SignalSealed) {
	if !h.sigLimit.Allow(sess.peerID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "rate_limited",
			Message: "signal rate limit exceeded",
			MsgID:   msg.MsgID,
		})
		return
	}

	if msg.From != sess.peerID {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "spoofed_from",
			Message: "from must match authenticated peer_id",
			MsgID:   msg.MsgID,
		})
		return
	}
	if msg.To == sess.peerID {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "self_signal",
			Message: "cannot signal self",
			MsgID:   msg.MsgID,
		})
		return
	}

	toBytes, err := protocol.ValidatePeerID(msg.To)
	if err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "invalid_target",
			Message: "invalid target peer_id",
			MsgID:   msg.MsgID,
		})
		return
	}
	fromBytes, err := protocol.ValidatePeerID(msg.From)
	if err != nil {
		return
	}
	msgIDBytes, err := protocol.ValidateHexBytes(msg.MsgID, protocol.SignalMsgIDBytes)
	if err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "invalid_msg_id",
			Message: "msg_id must be 16 lowercase hex bytes",
			MsgID:   msg.MsgID,
		})
		return
	}
	nonceBytes, err := protocol.DecodeB64Exact(msg.Nonce, protocol.SignalNonceBytes)
	if err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "invalid_nonce",
			Message: "nonce must be 24 bytes base64url",
			MsgID:   msg.MsgID,
		})
		return
	}
	ctBytes, err := protocol.DecodeB64Bounded(msg.Ciphertext, protocol.MinSignalCiphertextLen, protocol.MaxSignalCiphertextLen)
	if err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "invalid_ciphertext",
			Message: err.Error(),
			MsgID:   msg.MsgID,
		})
		return
	}
	sigBytes, err := protocol.DecodeB64Exact(msg.Sig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifySignalSig(sess.ikPub, toBytes, fromBytes, msgIDBytes, nonceBytes, ctBytes, sigBytes) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "invalid_signature",
			Message: "signal signature verification failed",
			MsgID:   msg.MsgID,
		})
		return
	}

	// If sender attached self-certified key bundle (for dialing public exits),
	// verify it strictly matches this authenticated session's keys.
	if msg.FromIKPub != "" || msg.FromEKPub != "" || msg.FromEKValidUntil != 0 || msg.FromEKSig != "" {
		if msg.FromIKPub != sess.ikPubB64 ||
			msg.FromEKPub != sess.ekPubB64 ||
			msg.FromEKValidUntil != sess.ekValidUntil ||
			msg.FromEKSig != sess.ekSigB64 {
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeSignalError,
				Code:    "invalid_sender_keys",
				Message: "attached sender keys do not match authenticated session",
				MsgID:   msg.MsgID,
			})
			return
		}
	}

	// Per-session msg_id replay protection.
	if sess.isDuplicateMsgID(msg.MsgID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "duplicate_msg_id",
			Message: "replayed msg_id rejected",
			MsgID:   msg.MsgID,
		})
		return
	}

	h.mu.RLock()
	target := h.sessions[msg.To]
	h.mu.RUnlock()

	// Do not distinguish between unknown, revoked, and offline targets (anti-enumeration).
	if target == nil {
		if msg.StoreIfOffline {
			// Only persist for existing non-revoked peers, but always return signal_queued
			// to prevent peer-existence enumeration.
			if h.store != nil {
				if rec, ok := h.store.GetPeer(msg.To); ok && !rec.Revoked {
					if err := h.store.EnqueueMailbox(msg, store.MaxMailboxTTL); err != nil {
						h.logger.Warn("mailbox enqueue failed", "from", sess.peerID[:12], "to", msg.To[:12], "err", err)
					} else {
						h.logger.Debug("signal queued offline", "from", sess.peerID[:12], "to", msg.To[:12])
					}
				}
			}
			sess.sendJSON(protocol.SignalQueued{
				Type:  protocol.TypeSignalQueued,
				MsgID: msg.MsgID,
			})
			return
		}
		h.logger.Debug("signal dropped: target offline", "from", sess.peerID[:12], "to", msg.To[:12])
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "peer_offline",
			Message: "target peer is not online",
			MsgID:   msg.MsgID,
		})
		return
	}

	// Route opaque envelope unmodified (strip store_if_offline hint).
	msg.StoreIfOffline = false
	if !target.sendJSON(msg) {
		h.logger.Warn("signal dropped: target queue full", "from", sess.peerID[:12], "to", msg.To[:12])
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeSignalError,
			Code:    "peer_busy",
			Message: "target peer send queue is full",
			MsgID:   msg.MsgID,
		})
	} else {
		h.logger.Debug("signal routed", "from", sess.peerID[:12], "to", msg.To[:12], "has_sender_keys", msg.FromIKPub != "")
	}
}

func (h *Hub) handleTelemetryReport(sess *session, msg protocol.TelemetryReport) {
	if !h.telLimit.Allow(sess.peerID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "rate_limited",
			Message: "telemetry_report rate limit exceeded",
		})
		return
	}

	now := h.nowFn().Unix()
	if err := msg.Payload.Validate(sess.peerID, now); err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_telemetry",
			Message: err.Error(),
		})
		return
	}

	sigBytes, err := protocol.DecodeB64Exact(msg.Sig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifyTelemetrySig(sess.ikPub, msg.Payload, sigBytes) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_signature",
			Message: "telemetry signature verification failed",
		})
		return
	}

	// Anti-enumeration + bounded memory: only store metrics for allowlisted non-revoked peers,
	// without revealing whether an arbitrary unknown PeerID exists on this coordinator.
	if rec, ok := h.store.GetPeer(msg.Payload.TargetPeerID); ok && !rec.Revoked && h.stats != nil {
		if err := h.stats.RecordReport(msg.Payload); err != nil {
			code := "invalid_telemetry"
			if err == stats.ErrStaleSeq {
				code = "stale_seq"
			} else if err == stats.ErrPairRateLimit {
				code = "rate_limited"
			}
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    code,
				Message: err.Error(),
			})
			return
		}
	}

	sess.sendJSON(protocol.TelemetryAck{
		Type:         protocol.TypeTelemetryAck,
		TargetPeerID: msg.Payload.TargetPeerID,
		Seq:          msg.Payload.Seq,
	})
}

func (h *Hub) handlePeerStatsReq(sess *session, msg protocol.PeerStatsReq) {
	if !h.statsLimit.Allow(sess.peerID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "rate_limited",
			Message: "peer_stats_req rate limit exceeded",
		})
		return
	}
	if len(msg.Peers) > protocol.MaxStatsQueryPeers {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "stats_limit_exceeded",
			Message: "peer_stats_req exceeds maximum allowed peers",
		})
		return
	}

	validPeers := make([]string, 0, len(msg.Peers))
	seen := make(map[string]struct{}, len(msg.Peers))
	for _, id := range msg.Peers {
		if _, err := protocol.ValidatePeerID(id); err != nil {
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    "invalid_peer_id",
				Message: "peer_stats_req contains malformed peer_id",
			})
			return
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		// Only return stats for existing non-revoked peers that the client explicitly named by 256-bit PeerID.
		if rec, ok := h.store.GetPeer(id); ok && !rec.Revoked {
			validPeers = append(validPeers, id)
		}
	}

	var list []protocol.PeerStatsSummary
	if h.stats != nil {
		list = h.stats.GetPeersStats(validPeers)
		// Privacy: only attach RecentThanks for the requesting peer's own summary.
		for i := range list {
			if list[i].PeerID == sess.peerID {
				list[i].RecentThanks = h.stats.GetRecentThanks(sess.peerID)
			}
		}
	} else {
		list = []protocol.PeerStatsSummary{}
	}

	sess.sendJSON(protocol.PeerStatsResp{
		Type:  protocol.TypePeerStatsResp,
		Stats: list,
	})
}

func (h *Hub) handlePeerThanks(sess *session, msg protocol.PeerThanks) {
	if !h.telLimit.Allow(sess.peerID) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "rate_limited",
			Message: "peer_thanks rate limit exceeded",
		})
		return
	}

	now := h.nowFn().Unix()
	if err := msg.Payload.Validate(sess.peerID, now); err != nil {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_thanks",
			Message: err.Error(),
		})
		return
	}

	sigBytes, err := protocol.DecodeB64Exact(msg.Sig, ed25519.SignatureSize)
	if err != nil || !protocol.VerifyThanksSig(sess.ikPub, msg.Payload, sigBytes) {
		sess.sendJSON(protocol.ErrorMessage{
			Type:    protocol.TypeError,
			Code:    "invalid_signature",
			Message: "thanks signature verification failed",
		})
		return
	}

	var totalThanks uint64
	var recorded bool
	var fromName string
	h.mu.RLock()
	if ps := h.presence[sess.peerID]; ps != nil {
		fromName = ps.entry.Descriptor.DisplayName
	}
	h.mu.RUnlock()

	if rec, ok := h.store.GetPeer(msg.Payload.TargetPeerID); ok && !rec.Revoked && h.stats != nil {
		total, err := h.stats.RecordThanksWithMeta(msg.Payload, fromName, sess.country)
		if err != nil {
			code := "invalid_thanks"
			if err == stats.ErrStaleSeq {
				code = "stale_seq"
			} else if err == stats.ErrThanksCooldown {
				code = "thanks_cooldown"
			}
			sess.sendJSON(protocol.ErrorMessage{
				Type:    protocol.TypeError,
				Code:    code,
				Message: err.Error(),
			})
			return
		}
		totalThanks = total
		recorded = true
	}

	sess.sendJSON(protocol.PeerThanksAck{
		Type:         protocol.TypePeerThanksAck,
		TargetPeerID: msg.Payload.TargetPeerID,
		Seq:          msg.Payload.Seq,
	})

	// Notify online seeder with sender metadata so they can see who thanked them.
	if recorded {
		h.mu.RLock()
		target := h.sessions[msg.Payload.TargetPeerID]
		h.mu.RUnlock()
		if target != nil {
			target.sendJSON(protocol.PeerThanksReceived{
				Type:        protocol.TypePeerThanksReceived,
				TotalThanks: totalThanks,
				Delta:       1,
				FromName:    fromName,
				FromCountry: sess.country,
				TS:          now,
			})
		}
	}
}

// SweepExpiredPresence removes expired presence descriptors and notifies watchers.
func (h *Hub) SweepExpiredPresence() int {
	now := h.nowFn().Unix()
	type expiredEvent struct {
		peerID        string
		targets       []*session
		publicTargets []*session
	}
	var events []expiredEvent

	h.mu.Lock()
	for pid, ps := range h.presence {
		if ps.expiresAt <= now {
			delete(h.presence, pid)
			var targets []*session
			if ws := h.watchers[pid]; len(ws) > 0 {
				targets = make([]*session, 0, len(ws))
				for w := range ws {
					targets = append(targets, w)
				}
			}
			var pubTargets []*session
			if !h.opts.DisablePublicExits && ps.entry.Descriptor.ExitReady && ps.entry.Descriptor.PublicExit {
				for w := range h.publicWatchers {
					if w.peerID != pid && matchesPublicFilterLocked(w, ps.entry.ObservedCountry) {
						pubTargets = append(pubTargets, w)
					}
				}
			}
			if len(targets) > 0 || len(pubTargets) > 0 {
				events = append(events, expiredEvent{peerID: pid, targets: targets, publicTargets: pubTargets})
			}
		}
	}
	// Clean expired seqTrack entries for offline peers to bound memory.
	for pid, st := range h.seqTrack {
		if st.lastExpiresAt <= now && h.sessions[pid] == nil {
			delete(h.seqTrack, pid)
		}
	}
	h.mu.Unlock()

	for _, ev := range events {
		if len(ev.targets) > 0 {
			h.broadcastJSON(ev.targets, protocol.PeerOffline{
				Type:   protocol.TypePeerOffline,
				PeerID: ev.peerID,
				Reason: "presence_expired",
			})
		}
		if len(ev.publicTargets) > 0 {
			h.broadcastJSON(ev.publicTargets, protocol.PublicPeerOffline{
				Type:   protocol.TypePublicPeerOffline,
				PeerID: ev.peerID,
				Reason: "presence_expired",
			})
		}
	}
	return len(events)
}

func (h *Hub) broadcastJSON(targets []*session, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	for _, s := range targets {
		s.sendRaw(data)
	}
}
