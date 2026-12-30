package proxy

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/egress"
)

const (
	maxUDPFlowsPerClient  = 512
	udpFlowIdleTimeout    = 60 * time.Second
	streamHeaderTimeout   = 5 * time.Second
	maxConcurrentDNS      = 24
	dnsRatePerSec         = 40.0
	dnsRateBurst          = 60.0
	maxConcurrentUDPQuery = 8
)

// peerQuota enforces per-PeerID stream, UDP flow, and DNS concurrency/rate limits
// across all concurrent QUIC connections belonging to the same peerID.
type peerQuota struct {
	refCount      int
	streams       atomic.Int32
	udpFlows      atomic.Int32
	dnsSem        chan struct{}
	udpResolveSem chan struct{}

	dnsMu     sync.Mutex
	dnsTokens float64
	dnsLast   time.Time
}

func newPeerQuota() *peerQuota {
	return &peerQuota{
		dnsSem:        make(chan struct{}, maxConcurrentDNS),
		udpResolveSem: make(chan struct{}, maxConcurrentUDPQuery),
		dnsTokens:     dnsRateBurst,
		dnsLast:       time.Now(),
	}
}

func (pq *peerQuota) allowDNS() bool {
	pq.dnsMu.Lock()
	defer pq.dnsMu.Unlock()
	now := time.Now()
	elapsed := now.Sub(pq.dnsLast).Seconds()
	if elapsed > 0 {
		pq.dnsTokens += elapsed * dnsRatePerSec
		if pq.dnsTokens > dnsRateBurst {
			pq.dnsTokens = dnsRateBurst
		}
		pq.dnsLast = now
	}
	if pq.dnsTokens < 1.0 {
		return false
	}
	pq.dnsTokens -= 1.0
	return true
}

// ClientRole distinguishes Trust Circle friends from opt-in Public Exit clients.
type ClientRole int

const (
	RoleTrusted ClientRole = iota
	RolePublic
)

// ClientAuthFunc authorizes an incoming mTLS client and assigns its role and stream limit.
type ClientAuthFunc func(peerID string, ikPub ed25519.PublicKey) (role ClientRole, maxStreams int, ok bool)

// ConnectedClient is an ephemeral in-memory view of one client currently connected to this Exit.
// Zero-Logging invariant: never persisted to disk and never includes target IPs or domains.
type ConnectedClient struct {
	PeerID      string `json:"peer_id"`
	DisplayName string `json:"display_name"`
	Country     string `json:"country"`
	IsPublic    bool   `json:"is_public"`
	ConnectedAt int64  `json:"connected_at"`
	Bytes       int64  `json:"bytes"`
}

// ExitConfig configures the Zero-Trust L4 Exit Proxy server.
type ExitConfig struct {
	TrustStore       *tpcrypto.TrustStore
	AuthorizeClient  ClientAuthFunc // Optional; defaults to TrustStore-only RoleTrusted
	LookupClientMeta func(peerID string, role ClientRole) (displayName, country string)
	OnClientsChanged func(clients []ConnectedClient)
	Filter           egress.Filter
	Limiter          *egress.Limiter
	LocalDNSServer   string // e.g. "1.1.1.1:53" or Android LinkProperties DNS
	MaxClients       int
	GetBatteryPct    func() int
	OnTraffic        func(deltaBytes int64)
}

type exitClientConn struct {
	peerID      string
	role        ClientRole
	displayName string
	country     string
	connectedAt int64
	bytes       atomic.Int64
	conn        *quic.Conn
	ctrlStream  *quic.Stream
	ctrlMu      sync.Mutex
	draining    atomic.Bool
	maxStreams  int
	peerRes     *peerQuota

	udpMu    sync.Mutex
	udpFlows map[uint32]*exitUDPFlow
}

type exitUDPFlow struct {
	flowID   uint32
	udpConn  *net.UDPConn
	lastUsed atomic.Int64
	closeFn  func()
}

// ExitServer handles inbound mTLS 1.3 QUIC sessions from trusted friends,
// enforces Anti-SSRF, per-peer stream caps, speed/volume limits, and graceful DRAIN.
type ExitServer struct {
	cfg ExitConfig

	draining      atomic.Bool
	seededBytes   atomic.Int64
	seededRxBytes atomic.Int64 // incoming from guests (client -> remote)
	seededTxBytes atomic.Int64 // outgoing to guests (remote -> client)

	mu       sync.RWMutex
	clients  map[*exitClientConn]struct{}
	quotas   map[string]*peerQuota
	localDNS string
}

func NewExitServer(cfg ExitConfig) *ExitServer {
	if cfg.Limiter == nil {
		cfg.Limiter = egress.NewLimiter(15, 0) // Optimal 15 Mbps, unlimited daily volume
	}
	if cfg.LocalDNSServer == "" {
		cfg.LocalDNSServer = "1.1.1.1:53"
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 3
	}
	if cfg.Filter.Blocklist == nil && !cfg.Filter.AllowLoopbackForTesting {
		bl := egress.NewDynamicBlocklist()
		bl.RefreshFromOS()
		cfg.Filter.Blocklist = bl
	}
	return &ExitServer{
		cfg:      cfg,
		clients:  make(map[*exitClientConn]struct{}),
		quotas:   make(map[string]*peerQuota),
		localDNS: cfg.LocalDNSServer,
	}
}

func (s *ExitServer) SetLocalDNS(addr string) {
	if addr == "" {
		return
	}
	s.mu.Lock()
	s.localDNS = addr
	s.mu.Unlock()
}

func (s *ExitServer) SetDraining(draining bool) {
	s.draining.Store(draining)
}

func (s *ExitServer) ActiveClients() int {
	s.mu.RLock()
	seen := make(map[string]struct{}, len(s.clients))
	for c := range s.clients {
		if !c.draining.Load() {
			seen[c.peerID] = struct{}{}
		}
	}
	s.mu.RUnlock()
	return len(seen)
}

func (s *ExitServer) PublicClients() int {
	s.mu.RLock()
	seen := make(map[string]struct{}, len(s.clients))
	for c := range s.clients {
		if !c.draining.Load() && c.role == RolePublic {
			seen[c.peerID] = struct{}{}
		}
	}
	s.mu.RUnlock()
	return len(seen)
}

// ConnectedClientsSnapshot returns a deduplicated ephemeral snapshot of all active clients on this Exit.
func (s *ExitServer) ConnectedClientsSnapshot() []ConnectedClient {
	s.mu.RLock()
	byPeer := make(map[string]ConnectedClient, len(s.clients))
	for c := range s.clients {
		if c.draining.Load() {
			continue
		}
		cur, exists := byPeer[c.peerID]
		if !exists {
			byPeer[c.peerID] = ConnectedClient{
				PeerID:      c.peerID,
				DisplayName: c.displayName,
				Country:     c.country,
				IsPublic:    c.role == RolePublic,
				ConnectedAt: c.connectedAt,
				Bytes:       c.bytes.Load(),
			}
		} else {
			cur.Bytes += c.bytes.Load()
			if c.connectedAt < cur.ConnectedAt {
				cur.ConnectedAt = c.connectedAt
			}
			if c.role == RoleTrusted {
				cur.IsPublic = false
			}
			if cur.DisplayName == "" && c.displayName != "" {
				cur.DisplayName = c.displayName
			}
			byPeer[c.peerID] = cur
		}
	}
	s.mu.RUnlock()

	out := make([]ConnectedClient, 0, len(byPeer))
	for _, cl := range byPeer {
		out = append(out, cl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsPublic != out[j].IsPublic {
			return !out[i].IsPublic // Trusted Circle friends first
		}
		if out[i].ConnectedAt != out[j].ConnectedAt {
			return out[i].ConnectedAt < out[j].ConnectedAt
		}
		return out[i].PeerID < out[j].PeerID
	})
	return out
}

func (s *ExitServer) notifyClientsChanged() {
	if s.cfg.OnClientsChanged != nil {
		go s.cfg.OnClientsChanged(s.ConnectedClientsSnapshot())
	}
}

func (s *ExitServer) SetMaxClients(n int) {
	if n > 0 {
		s.mu.Lock()
		s.cfg.MaxClients = n
		s.mu.Unlock()
	}
}

func (s *ExitServer) SeededBytes() int64 {
	return s.seededBytes.Load()
}

func (s *ExitServer) SeededRxBytes() int64 {
	return s.seededRxBytes.Load()
}

func (s *ExitServer) SeededTxBytes() int64 {
	return s.seededTxBytes.Load()
}

// BroadcastDrain sends RFC-0001 §7.2 DRAIN(graceMs, reason) to all connected clients,
// stopping new streams/flows immediately and force-closing lingering sessions after graceMs.
func (s *ExitServer) BroadcastDrain(graceMs uint16, reason byte) {
	s.draining.Store(true)
	s.drainMatching(graceMs, reason, func(*exitClientConn) bool { return true }, true)
}

// BroadcastDrainPublic gracefully drains and closes ONLY RolePublic clients (e.g. when the owner
// turns off Open Sharing while keeping Trusted Circle seeding active).
func (s *ExitServer) BroadcastDrainPublic(graceMs uint16, reason byte) {
	s.drainMatching(graceMs, reason, func(c *exitClientConn) bool { return c.role == RolePublic }, true)
}

// KickPeer immediately closes all active Exit sessions belonging to peerID (RFC-0001 §3.2 Revocation).
func (s *ExitServer) KickPeer(peerID string, code quic.ApplicationErrorCode, reason string) {
	s.mu.RLock()
	var targets []*quic.Conn
	for c := range s.clients {
		if c.peerID == peerID {
			targets = append(targets, c.conn)
		}
	}
	s.mu.RUnlock()
	for _, conn := range targets {
		_ = conn.CloseWithError(code, reason)
	}
}

func (s *ExitServer) drainMatching(graceMs uint16, reason byte, match func(*exitClientConn) bool, forceCloseAfterGrace bool) {
	var payload [3]byte
	binary.BigEndian.PutUint16(payload[0:2], graceMs)
	payload[2] = reason

	s.mu.RLock()
	var list []*exitClientConn
	for c := range s.clients {
		if match(c) {
			list = append(list, c)
		}
	}
	s.mu.RUnlock()

	for _, c := range list {
		c.draining.Store(true)
		c.ctrlMu.Lock()
		if c.ctrlStream != nil {
			_ = WriteControlFrame(c.ctrlStream, CtrlDrain, payload[:])
		}
		c.ctrlMu.Unlock()
		if forceCloseAfterGrace {
			wait := time.Duration(graceMs) * time.Millisecond
			if wait <= 0 {
				wait = 3 * time.Second
			}
			target := c
			time.AfterFunc(wait+200*time.Millisecond, func() {
				if target.draining.Load() {
					_ = target.conn.CloseWithError(0x05, "exit drained")
				}
			})
		}
	}
}

// ServeListener accepts mTLS 1.3 QUIC connections until ctx is done or ln closes.
func (s *ExitServer) ServeListener(ctx context.Context, ln *quic.Listener) error {
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		go s.HandleConnection(ctx, conn)
	}
}

// HandleConnection serves one authenticated Client QUIC connection.
func (s *ExitServer) HandleConnection(ctx context.Context, conn *quic.Conn) {
	peerID, ikPub, ok := tpcrypto.VerifiedPeerIdentity(conn.ConnectionState().TLS)
	if !ok {
		_ = conn.CloseWithError(0x20, "unverified mTLS identity")
		return
	}

	var role ClientRole
	var maxStreams int
	if s.cfg.AuthorizeClient != nil {
		var allowed bool
		role, maxStreams, allowed = s.cfg.AuthorizeClient(peerID, ikPub)
		if !allowed {
			_ = conn.CloseWithError(0x20, "peer not authorized")
			return
		}
	} else {
		peerRec, trusted := s.cfg.TrustStore.Get(peerID)
		if !trusted || peerRec.Revoked || !peerRec.CanConnectAsClient {
			_ = conn.CloseWithError(0x20, "peer not authorized")
			return
		}
		role = RoleTrusted
		maxStreams = peerRec.MaxStreams
	}

	if s.draining.Load() {
		_ = conn.CloseWithError(0x05, "exit draining")
		return
	}

	var evictVictim *exitClientConn
	var staleSamePeer []*exitClientConn
	s.mu.Lock()
	activePeers := make(map[string]struct{}, len(s.clients))
	for c := range s.clients {
		if c.peerID == peerID {
			staleSamePeer = append(staleSamePeer, c)
		}
		if !c.draining.Load() {
			activePeers[c.peerID] = struct{}{}
			if role == RoleTrusted && c.role == RolePublic && evictVictim == nil {
				evictVictim = c
			}
		}
	}
	_, alreadyConnected := activePeers[peerID]
	if !alreadyConnected && len(activePeers) >= s.cfg.MaxClients {
		if role == RoleTrusted && evictVictim != nil {
			// Trusted Circle friends always take priority over public guests.
			evictVictim.draining.Store(true)
		} else {
			s.mu.Unlock()
			_ = conn.CloseWithError(0x02, "max clients reached")
			return
		}
	}
	// Bound concurrent duplicate connections from the same peer:
	// - RolePublic: keep at most 1 active connection (replace older immediately on reconnect).
	// - RoleTrusted: keep at most 2 (1 previous during soft handover), sharing per-peer quota.
	maxPriorConns := 1
	if role == RolePublic {
		maxPriorConns = 0
	}
	var dropDuplicates []*quic.Conn
	if len(staleSamePeer) > maxPriorConns {
		sort.Slice(staleSamePeer, func(i, j int) bool {
			return staleSamePeer[i].connectedAt < staleSamePeer[j].connectedAt
		})
		excess := len(staleSamePeer) - maxPriorConns
		for i := 0; i < excess; i++ {
			staleSamePeer[i].draining.Store(true)
			dropDuplicates = append(dropDuplicates, staleSamePeer[i].conn)
		}
	}
	var displayName, country string
	if s.cfg.LookupClientMeta != nil {
		displayName, country = s.cfg.LookupClientMeta(peerID, role)
	}
	if country == "" {
		country = "ZZ"
	}

	pq := s.quotas[peerID]
	if pq == nil {
		pq = newPeerQuota()
		s.quotas[peerID] = pq
	}
	pq.refCount++

	ec := &exitClientConn{
		peerID:      peerID,
		role:        role,
		displayName: displayName,
		country:     country,
		connectedAt: time.Now().Unix(),
		conn:        conn,
		maxStreams:  maxStreams,
		peerRes:     pq,
		udpFlows:    make(map[uint32]*exitUDPFlow),
	}
	if ec.maxStreams <= 0 {
		if role == RolePublic {
			ec.maxStreams = 128
		} else {
			ec.maxStreams = 256
		}
	}
	s.clients[ec] = struct{}{}
	s.mu.Unlock()
	s.notifyClientsChanged()

	for _, dupConn := range dropDuplicates {
		_ = dupConn.CloseWithError(0x05, "replaced by newer session")
	}

	if evictVictim != nil {
		var payload [3]byte
		binary.BigEndian.PutUint16(payload[0:2], 3000)
		payload[2] = DrainPublicOff
		evictVictim.ctrlMu.Lock()
		if evictVictim.ctrlStream != nil {
			_ = WriteControlFrame(evictVictim.ctrlStream, CtrlDrain, payload[:])
		}
		evictVictim.ctrlMu.Unlock()
		victimConn := evictVictim.conn
		time.AfterFunc(3200*time.Millisecond, func() {
			_ = victimConn.CloseWithError(0x05, "preempted by trusted peer")
		})
	}

	defer func() {
		s.mu.Lock()
		delete(s.clients, ec)
		if pq := s.quotas[ec.peerID]; pq != nil {
			pq.refCount--
			if pq.refCount <= 0 {
				delete(s.quotas, ec.peerID)
			}
		}
		s.mu.Unlock()
		ec.closeAllUDPFlows()
		_ = conn.CloseWithError(0, "session ended")
		s.notifyClientsChanged()
	}()

	// First stream MUST be Control Stream (Stream 0).
	ctrlCtx, cancelCtrl := context.WithTimeout(ctx, 5*time.Second)
	ctrlStream, err := conn.AcceptStream(ctrlCtx)
	cancelCtrl()
	if err != nil {
		return
	}
	ec.ctrlMu.Lock()
	ec.ctrlStream = ctrlStream
	ec.ctrlMu.Unlock()

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		s.serveControlStream(sessionCtx, ec, ctrlStream)
	}()
	go func() {
		defer wg.Done()
		s.serveUDPDatagrams(sessionCtx, ec)
	}()

	// Accept L4 TCP / UDP-fallback streams.
	for {
		stream, err := conn.AcceptStream(sessionCtx)
		if err != nil {
			break
		}
		if s.draining.Load() || ec.draining.Load() {
			_, _ = stream.Write([]byte{StatusDraining})
			_ = stream.Close()
			continue
		}
		if int(ec.peerRes.streams.Add(1)) > ec.maxStreams {
			ec.peerRes.streams.Add(-1)
			_, _ = stream.Write([]byte{StatusQuotaExceeded})
			_ = stream.Close()
			continue
		}
		go func(st *quic.Stream) {
			defer ec.peerRes.streams.Add(-1)
			s.handleDataStream(sessionCtx, ec, st)
		}(stream)
	}

	cancel()
	wg.Wait()
}

func (s *ExitServer) serveControlStream(ctx context.Context, ec *exitClientConn, stream *quic.Stream) {
	// Send initial HELLO_CAPS (proto ver=1, maxStreams uint16).
	var caps [3]byte
	caps[0] = ProtoVer
	binary.BigEndian.PutUint16(caps[1:3], uint16(ec.maxStreams))
	ec.ctrlMu.Lock()
	_ = WriteControlFrame(stream, CtrlHelloCaps, caps[:])
	ec.ctrlMu.Unlock()

	for {
		fType, payload, err := ReadControlFrame(stream)
		if err != nil {
			return
		}
		switch fType {
		case CtrlPing:
			if len(payload) != 8 {
				continue
			}
			var pong [10]byte
			copy(pong[0:8], payload)
			load := byte(min(100, s.ActiveClients()*25))
			bat := byte(100)
			if s.cfg.GetBatteryPct != nil {
				bat = byte(max(0, min(100, s.cfg.GetBatteryPct())))
			}
			pong[8] = load
			pong[9] = bat
			ec.ctrlMu.Lock()
			_ = WriteControlFrame(stream, CtrlPong, pong[:])
			ec.ctrlMu.Unlock()

		case CtrlDNSReq:
			if len(payload) < 2+egress.MinDNSMessageBytes || len(payload) > 2+egress.MaxDNSQueryBytes {
				if len(payload) >= 2 {
					reqID := binary.BigEndian.Uint16(payload[0:2])
					s.sendDNSResp(ec, reqID, StatusDestForbidden, nil)
				}
				continue
			}
			reqID := binary.BigEndian.Uint16(payload[0:2])
			if s.draining.Load() || ec.draining.Load() {
				s.sendDNSResp(ec, reqID, StatusDraining, nil)
				continue
			}
			if !ec.peerRes.allowDNS() {
				s.sendDNSResp(ec, reqID, StatusQuotaExceeded, nil)
				continue
			}
			select {
			case ec.peerRes.dnsSem <- struct{}{}:
				rawQuery := append([]byte(nil), payload[2:]...)
				go func() {
					defer func() { <-ec.peerRes.dnsSem }()
					s.handleDNSQuery(ctx, ec, reqID, rawQuery)
				}()
			default:
				s.sendDNSResp(ec, reqID, StatusQuotaExceeded, nil)
			}

		case CtrlModeSwitch, CtrlHelloCaps:
			// Acknowledged passively (STANDBY <-> ACTIVE).
		}
	}
}

func (s *ExitServer) dnsUpstreams() []string {
	s.mu.RLock()
	local := s.localDNS
	s.mu.RUnlock()

	if s.cfg.Filter.AllowLoopbackForTesting {
		return []string{local}
	}

	publicDefaults := s.cfg.Filter.PublicDNSServers
	if len(publicDefaults) == 0 {
		publicDefaults = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}

	var upstreams []string
	seen := make(map[string]struct{}, 4)
	add := func(addr string) {
		if addr == "" {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		upstreams = append(upstreams, addr)
	}

	// If Android/OS DNS is itself a public IP (e.g. carrier ISP DNS), prefer it first;
	// if it is a private/LAN router IP (e.g. 192.168.1.1:53), try public anycast DNS FIRST
	// so home router dnsmasq is never touched unless external UDP:53 is blocked on this network.
	localIsPublic := false
	if host, _, err := net.SplitHostPort(local); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && s.cfg.Filter.IsAllowedIP(ip) {
			localIsPublic = true
		}
	}
	if localIsPublic {
		add(local)
	}
	for _, pub := range publicDefaults {
		add(pub)
	}
	if !localIsPublic && local != "" {
		add(local)
	}
	return upstreams
}

func (s *ExitServer) handleDNSQuery(ctx context.Context, ec *exitClientConn, reqID uint16, query []byte) {
	if s.draining.Load() || ec.draining.Load() {
		s.sendDNSResp(ec, reqID, StatusDraining, nil)
		return
	}

	// Validate RFC 1035 DNS query BEFORE touching any resolver (blocks LAN PTR, .local, ANY/AXFR, CH, oversized).
	if err := s.cfg.Filter.ValidateDNSQuery(query); err != nil {
		if errors.Is(err, egress.ErrDNSQueryForbidden) {
			if refused, ok := egress.BuildDNSRefusedResponse(query); ok {
				s.sendDNSResp(ec, reqID, StatusOK, refused)
				return
			}
		}
		s.sendDNSResp(ec, reqID, StatusDestForbidden, nil)
		return
	}

	if err := s.cfg.Limiter.Wait(ctx, len(query)); err != nil {
		s.sendDNSResp(ec, reqID, StatusQuotaExceeded, nil)
		return
	}
	qDelta := int64(len(query))
	ec.bytes.Add(qDelta)
	s.seededBytes.Add(qDelta)
	s.seededRxBytes.Add(qDelta)
	if s.cfg.OnTraffic != nil {
		s.cfg.OnTraffic(qDelta)
	}

	upstreams := s.dnsUpstreams()
	var resp []byte
	var lastStatus byte = StatusUnreachable

	for _, dnsAddr := range upstreams {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "udp", dnsAddr)
		if err != nil {
			lastStatus = StatusUnreachable
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		if _, err := conn.Write(query); err != nil {
			_ = conn.Close()
			lastStatus = StatusUnreachable
			continue
		}
		respBuf := make([]byte, 4096)
		n, err := conn.Read(respBuf)
		_ = conn.Close()
		if err != nil {
			lastStatus = StatusTimeout
			continue
		}
		resp = respBuf[:n]
		break
	}
	if len(resp) == 0 {
		s.sendDNSResp(ec, reqID, lastStatus, nil)
		return
	}

	// Filter DNS responses pointing to private/LAN/NAT64/local-subnet IPs (blocks DNS rebinding & LAN discovery).
	if err := s.cfg.Filter.ValidateDNSResponse(resp); err != nil {
		if errors.Is(err, egress.ErrDestForbidden) {
			if refused, ok := egress.BuildDNSRefusedResponse(query); ok {
				s.sendDNSResp(ec, reqID, StatusOK, refused)
				return
			}
			s.sendDNSResp(ec, reqID, StatusDestForbidden, nil)
			return
		}
		s.sendDNSResp(ec, reqID, StatusUnreachable, nil)
		return
	}

	if err := s.cfg.Limiter.Wait(ctx, len(resp)); err != nil {
		s.sendDNSResp(ec, reqID, StatusQuotaExceeded, nil)
		return
	}
	rDelta := int64(len(resp))
	ec.bytes.Add(rDelta)
	s.seededBytes.Add(rDelta)
	s.seededTxBytes.Add(rDelta)
	if s.cfg.OnTraffic != nil {
		s.cfg.OnTraffic(rDelta)
	}
	s.sendDNSResp(ec, reqID, StatusOK, resp)
}

func (s *ExitServer) sendDNSResp(ec *exitClientConn, reqID uint16, status byte, wire []byte) {
	out := make([]byte, 3+len(wire))
	binary.BigEndian.PutUint16(out[0:2], reqID)
	out[2] = status
	copy(out[3:], wire)
	ec.ctrlMu.Lock()
	if ec.ctrlStream != nil {
		_ = WriteControlFrame(ec.ctrlStream, CtrlDNSResp, out)
	}
	ec.ctrlMu.Unlock()
}

func (s *ExitServer) handleDataStream(ctx context.Context, ec *exitClientConn, stream *quic.Stream) {
	defer stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(streamHeaderTimeout))
	cmd, dst, err := ReadStreamHeader(stream)
	if err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	if cmd != CmdTCP {
		_, _ = stream.Write([]byte{StatusUnreachable})
		return
	}

	host := dst.Host
	if dst.IP.IsValid() {
		host = dst.IP.Unmap().String()
	}

	// RFC-0001 §3.4: Mandatory post-DNS Anti-SSRF check before dialing!
	remote, err := s.cfg.Filter.SafeDialTCP(ctx, host, dst.Port)
	if err != nil {
		status := StatusUnreachable
		if errors.Is(err, egress.ErrDestForbidden) {
			status = StatusDestForbidden
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			status = StatusTimeout
		}
		_, _ = stream.Write([]byte{status})
		return
	}
	defer remote.Close()

	if _, err := stream.Write([]byte{StatusOK}); err != nil {
		return
	}

	// Bidirectional rate-limited pipe (zero traffic logging!).
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.throttledCopy(ctx, ec, remote, stream, true)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		s.throttledCopy(ctx, ec, stream, remote, false)
		_ = stream.Close()
	}()
	wg.Wait()
}

func (s *ExitServer) throttledCopy(ctx context.Context, ec *exitClientConn, dst io.Writer, src io.Reader, fromClient bool) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if wErr := s.cfg.Limiter.Wait(ctx, n); wErr != nil {
				return
			}
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
			delta := int64(n)
			ec.bytes.Add(delta)
			s.seededBytes.Add(delta)
			if fromClient {
				s.seededRxBytes.Add(delta)
			} else {
				s.seededTxBytes.Add(delta)
			}
			if s.cfg.OnTraffic != nil {
				s.cfg.OnTraffic(delta)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *ExitServer) serveUDPDatagrams(ctx context.Context, ec *exitClientConn) {
	// Background reaper for idle UDP flows (60s TTL per RFC-0001 §6.3).
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cutoff := time.Now().Add(-udpFlowIdleTimeout).Unix()
				ec.udpMu.Lock()
				for id, f := range ec.udpFlows {
					if f.lastUsed.Load() < cutoff {
						delete(ec.udpFlows, id)
						go f.closeFn()
					}
				}
				ec.udpMu.Unlock()
			}
		}
	}()

	for {
		raw, err := ec.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if s.draining.Load() || ec.draining.Load() {
			continue
		}
		flowID, dst, payload, err := DecodeUDPDatagram(raw)
		if err != nil || !s.cfg.Filter.IsAllowedPort(dst.Port) {
			continue
		}

		// Fast path: IP literal destination.
		if dst.IP.IsValid() {
			if !s.cfg.Filter.IsAllowedIP(dst.IP) {
				continue
			}
			s.forwardUDPDatagram(ctx, ec, flowID, dst.IP.Unmap(), dst.Port, payload)
			continue
		}

		// FQDN UDP destination: resolve asynchronously with bounded concurrency so slow DNS
		// never stalls the ReceiveDatagram loop.
		if dst.Host == "" || !s.cfg.Filter.IsAllowedHostname(dst.Host) {
			continue
		}
		payloadCopy := append([]byte(nil), payload...)
		hostCopy := dst.Host
		portCopy := dst.Port
		select {
		case ec.peerRes.udpResolveSem <- struct{}{}:
			go func() {
				defer func() { <-ec.peerRes.udpResolveSem }()
				rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				ips, err := s.cfg.Filter.ResolveAllowedIPs(rctx, hostCopy)
				cancel()
				if err != nil || len(ips) == 0 {
					return
				}
				s.forwardUDPDatagram(ctx, ec, flowID, ips[0], portCopy, payloadCopy)
			}()
		default:
			// Drop if too many concurrent UDP FQDN lookups are already in flight for this peer.
		}
	}
}

func (s *ExitServer) forwardUDPDatagram(ctx context.Context, ec *exitClientConn, flowID uint32, dstIP netip.Addr, port uint16, payload []byte) {
	if s.draining.Load() || ec.draining.Load() {
		return
	}
	if err := s.cfg.Limiter.Wait(ctx, len(payload)); err != nil {
		return
	}

	flow := s.getOrCreateUDPFlow(ctx, ec, flowID)
	if flow == nil {
		return
	}
	flow.lastUsed.Store(time.Now().Unix())
	dstAddr := &net.UDPAddr{IP: net.IP(dstIP.Unmap().AsSlice()), Port: int(port)}
	if _, err := flow.udpConn.WriteToUDP(payload, dstAddr); err == nil {
		delta := int64(len(payload))
		ec.bytes.Add(delta)
		s.seededBytes.Add(delta)
		s.seededRxBytes.Add(delta)
		if s.cfg.OnTraffic != nil {
			s.cfg.OnTraffic(delta)
		}
	}
}

func (s *ExitServer) getOrCreateUDPFlow(ctx context.Context, ec *exitClientConn, flowID uint32) *exitUDPFlow {
	ec.udpMu.Lock()
	if f, ok := ec.udpFlows[flowID]; ok {
		ec.udpMu.Unlock()
		return f
	}
	if s.draining.Load() || ec.draining.Load() {
		ec.udpMu.Unlock()
		return nil
	}
	if int(ec.peerRes.udpFlows.Add(1)) > maxUDPFlowsPerClient {
		ec.peerRes.udpFlows.Add(-1)
		ec.udpMu.Unlock()
		return nil
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		ec.peerRes.udpFlows.Add(-1)
		ec.udpMu.Unlock()
		return nil
	}
	var once sync.Once
	f := &exitUDPFlow{
		flowID:  flowID,
		udpConn: udpConn,
		closeFn: func() {
			once.Do(func() {
				_ = udpConn.Close()
				ec.peerRes.udpFlows.Add(-1)
			})
		},
	}
	f.lastUsed.Store(time.Now().Unix())
	ec.udpFlows[flowID] = f
	ec.udpMu.Unlock()

	go func() {
		defer func() {
			ec.udpMu.Lock()
			delete(ec.udpFlows, flowID)
			ec.udpMu.Unlock()
			f.closeFn()
		}()
		buf := make([]byte, 2048)
		for {
			n, from, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if s.draining.Load() || ec.draining.Load() {
				return
			}
			ip, ok := netip.AddrFromSlice(from.IP)
			if !ok || !s.cfg.Filter.IsAllowedIP(ip.Unmap()) {
				continue
			}
			f.lastUsed.Store(time.Now().Unix())
			if err := s.cfg.Limiter.Wait(ctx, n); err != nil {
				return
			}
			dg, err := EncodeUDPDatagram(flowID, TargetAddr{IP: ip.Unmap(), Port: uint16(from.Port)}, buf[:n])
			if err != nil || len(dg) > MaxDatagramPayload {
				continue
			}
			if err := ec.conn.SendDatagram(dg); err == nil {
				delta := int64(n)
				ec.bytes.Add(delta)
				s.seededBytes.Add(delta)
				s.seededTxBytes.Add(delta)
				if s.cfg.OnTraffic != nil {
					s.cfg.OnTraffic(delta)
				}
			}
		}
	}()
	return f
}

func (ec *exitClientConn) closeAllUDPFlows() {
	ec.udpMu.Lock()
	for id, f := range ec.udpFlows {
		delete(ec.udpFlows, id)
		f.closeFn()
	}
	ec.udpMu.Unlock()
}
