package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/egress"
	"telepat/core/pkg/netstack"
	"telepat/core/pkg/pool"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/punch"
	"telepat/core/pkg/signal"
	"telepat/core/pkg/udpmux"
)

// Config configures a full Dual-Mode Telepat peer Node.
type Config struct {
	Identity                *tpcrypto.Identity
	TrustStore              *tpcrypto.TrustStore
	ListenUDPPort           int                               // 0 = ephemeral OS port
	PacketConnFactory       func() (net.PacketConn, error)    // Optional custom UDP socket factory (e.g. NetEm tests)
	AllowLoopbackForTesting bool                              // MUST be false in production; only for local loopback tests
	LocalDNSServer          string
	MaxRateMbps             int   // Default 15 Mbps (optimal thermal/battery balance)
	DailyLimitMB            int64 // Default 0 (unlimited)
	MaxClients              int   // Default 3

	OnCoordinatorState  func(connected bool, country string, err error)
	OnPeerOnline        func(p signal.PeerPresence)
	OnPeerOffline       func(peerID, reason string)
	OnPublicRoster      func(peers []signal.PeerPresence)
	OnPublicPeerOnline  func(p signal.PeerPresence)
	OnPublicPeerOffline func(peerID, reason string)
	OnPeerStats         func(rawJSON string)
	OnTunnelState       func(state, primaryPeerID, standbyPeerID string, rttMS int, detail string)
	OnConnectedClients  func(clients []proxy.ConnectedClient)
	OnThanksReceived    func(totalThanks, delta uint64)
	OnThanksDetail      func(totalThanks, delta uint64, fromName, fromCountry string, ts int64)
	OnFriendAdded       func(peer tpcrypto.TrustedPeer, usedToken string)
	OnFriendPaired      func(peerID string)
	OnUDPDatagram       func(flowID uint32, from proxy.TargetAddr, payload []byte)
}

type publicAdmission struct {
	ikPub     ed25519.PublicKey
	expiresAt time.Time
}

type peerClientMeta struct {
	displayName string
	country     string
	updatedAt   time.Time
}

type offerRateState struct {
	tokens float64
	last   time.Time
}

const (
	maxPendingPublicAdmissions = 64
	maxClientMetaEntries       = 128
	publicAdmissionTTL         = 30 * time.Second
	stunFreshnessWindow        = 25 * time.Second
	stunKeepaliveInterval      = 12 * time.Second
	maxConsecutiveStunFailures = 2
	offerPeerRatePerSec        = 0.5  // 1 offer / 2s sustained per peer
	offerPeerBurst             = 4.0
	offerGlobalPublicPerSec    = 10.0 // 10 public offers / s globally
	offerGlobalPublicBurst     = 20.0
)

// Node orchestrates the complete RFC-0001 Dual-Mode P2P node on a SINGLE UDP socket:
// udpmux + Dual-Port STUN + HMAC Hole Punching + QUIC mTLS 1.3 Transport (both Client & Exit) +
// Seamless Failover Pool Manager + gVisor netstack TUN Bridge + Coordinator WSS signaling.
type Node struct {
	cfg          Config
	id           *tpcrypto.Identity
	trust        *tpcrypto.TrustStore
	limiter      *egress.Limiter
	blocklist    *egress.DynamicBlocklist
	egressFilter egress.Filter

	mux     *udpmux.Mux
	puncher *punch.Puncher
	quicTr  *quic.Transport
	quicLn  *quic.Listener

	exitSrv *proxy.ExitServer
	poolMgr *pool.Manager
	sigCli  *signal.Client

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Runtime state
	exitEnabled    atomic.Bool
	publicExit     atomic.Bool
	watchPublic    atomic.Bool
	overForeignVPN atomic.Bool
	routeGen       atomic.Uint64
	maxClients     atomic.Int32
	batteryPct     atomic.Int32
	charging       atomic.Bool

	stunMu       sync.Mutex
	metaMu       sync.RWMutex
	displayName  string
	netKind      string
	coordURL     string
	coordHost    string
	inviteTok    string
	country      string
	stunPorts    []int
	natRes       udpmux.NATResult
	lastStunAt   time.Time
	stunFailCnt  int
	coordUp      bool
	coordDownCh  chan struct{}
	routeWakeCh  chan struct{}
	bridge       *netstack.Bridge
	socksLn      net.Listener

	pubMu            sync.RWMutex
	publicPeers      map[string]signal.PeerPresence
	publicAdmissions map[string]publicAdmission
	clientMeta       map[string]peerClientMeta // Ephemeral E2E metadata from DIAL_OFFER
	trustedCountry   map[string]string         // Observed country from friend presence

	offerRateMu         sync.Mutex
	offerPeerRates      map[string]*offerRateState
	offerGlobalPubToken float64
	offerGlobalPubLast  time.Time

	dialMu          sync.Mutex
	pendingDials    map[string]chan signal.SealedSignal
	pendingDialMsgs map[string]string // signal msg_id -> session_id for instant signal_error abort

	friendMu        sync.Mutex
	friendInvites   map[string]int64  // inviteToken -> expiresAt unix seconds
	pendingPairAcks map[string]string // targetPeerID -> inviteToken awaiting friend_ack
}

// New initializes a Dual-Mode Node bound to a single UDP socket ready for both outbound and inbound P2P.
func New(parentCtx context.Context, cfg Config) (*Node, error) {
	if cfg.Identity == nil {
		return nil, errors.New("identity is required")
	}
	if cfg.TrustStore == nil {
		cfg.TrustStore = tpcrypto.NewTrustStore()
	}
	if cfg.MaxRateMbps <= 0 {
		cfg.MaxRateMbps = 15
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 3
	}
	if cfg.LocalDNSServer == "" {
		cfg.LocalDNSServer = "1.1.1.1:53"
	}

	var mux *udpmux.Mux
	if cfg.PacketConnFactory != nil {
		pconn, err := cfg.PacketConnFactory()
		if err != nil {
			return nil, fmt.Errorf("create packet conn: %w", err)
		}
		mux = udpmux.NewWithFactory(pconn, cfg.PacketConnFactory)
	} else {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: cfg.ListenUDPPort})
		if err != nil {
			return nil, fmt.Errorf("listen udp: %w", err)
		}
		mux = udpmux.New(udpConn)
	}
	puncher := punch.New(mux)

	ctx, cancel := context.WithCancel(parentCtx)
	limiter := egress.NewLimiter(cfg.MaxRateMbps, cfg.DailyLimitMB)
	var blocklist *egress.DynamicBlocklist
	if !cfg.AllowLoopbackForTesting {
		blocklist = egress.NewDynamicBlocklist()
		blocklist.RefreshFromOS()
	}
	egressFilter := egress.Filter{
		AllowLoopbackForTesting: cfg.AllowLoopbackForTesting,
		Blocklist:               blocklist,
	}

	n := &Node{
		cfg:                 cfg,
		id:                  cfg.Identity,
		trust:               cfg.TrustStore,
		limiter:             limiter,
		blocklist:           blocklist,
		egressFilter:        egressFilter,
		mux:                 mux,
		puncher:             puncher,
		ctx:                 ctx,
		cancel:              cancel,
		netKind:             "wifi",
		natRes:              udpmux.NATResult{NATType: "unknown"},
		routeWakeCh:         make(chan struct{}, 1),
		publicPeers:         make(map[string]signal.PeerPresence),
		publicAdmissions:    make(map[string]publicAdmission),
		clientMeta:          make(map[string]peerClientMeta),
		trustedCountry:      make(map[string]string),
		offerPeerRates:      make(map[string]*offerRateState),
		offerGlobalPubToken: offerGlobalPublicBurst,
		offerGlobalPubLast:  time.Now(),
		pendingDials:        make(map[string]chan signal.SealedSignal),
		pendingDialMsgs:     make(map[string]string),
		friendInvites:       make(map[string]int64),
		pendingPairAcks:     make(map[string]string),
	}
	n.batteryPct.Store(100)
	n.maxClients.Store(int32(cfg.MaxClients))
	n.watchPublic.Store(true)

	exitTLS, err := tpcrypto.BuildExitTLSConfigWithAuth(cfg.Identity, func(peerID string, ikPub ed25519.PublicKey) error {
		if _, _, ok := n.authorizeIncomingPeer(peerID, ikPub); !ok {
			return errors.New("peer not authorized as client")
		}
		return nil
	})
	if err != nil {
		cancel()
		_ = mux.Close()
		return nil, fmt.Errorf("exit tls config: %w", err)
	}

	quicTr := &quic.Transport{Conn: mux}
	quicLn, err := quicTr.Listen(exitTLS, defaultQUICConfig())
	if err != nil {
		cancel()
		_ = quicTr.Close()
		_ = mux.Close()
		return nil, fmt.Errorf("quic listen: %w", err)
	}
	n.quicTr = quicTr
	n.quicLn = quicLn

	n.exitSrv = proxy.NewExitServer(proxy.ExitConfig{
		TrustStore:       cfg.TrustStore,
		AuthorizeClient:  n.authorizeIncomingPeer,
		LookupClientMeta: n.lookupClientMeta,
		OnClientsChanged: cfg.OnConnectedClients,
		Filter:           egressFilter,
		Limiter:          limiter,
		LocalDNSServer:   cfg.LocalDNSServer,
		MaxClients:       cfg.MaxClients,
		GetBatteryPct:    func() int { return int(n.batteryPct.Load()) },
	})
	// Exit is off until SetExitPolicy(true, ...) is called.
	n.exitSrv.SetDraining(true)

	n.poolMgr = pool.New(ctx, pool.Config{
		TrustStore: cfg.TrustStore,
		Dial:       n.dialPeer,
		OnState: func(state, primaryID, standbyID string, rttMS int, detail string) {
			if n.cfg.OnTunnelState != nil {
				n.cfg.OnTunnelState(state, primaryID, standbyID, rttMS, detail)
			}
		},
		OnDatagram: func(flowID uint32, from proxy.TargetAddr, payload []byte) {
			n.metaMu.RLock()
			br := n.bridge
			n.metaMu.RUnlock()
			if br != nil {
				br.DeliverUDPDatagram(flowID, from, payload)
			}
			if n.cfg.OnUDPDatagram != nil {
				n.cfg.OnUDPDatagram(flowID, from, payload)
			}
		},
		OnTelemetry: func(targetPeerID string, rxBytes, txBytes uint64, rttMS int, punchOK bool, disconnectKind string) {
			if n.sigCli != nil {
				_ = n.sigCli.SendTelemetry(n.ctx, targetPeerID, rxBytes, txBytes, 60, rttMS, 0, punchOK, disconnectKind)
			}
		},
	})

	n.sigCli = signal.NewClient(cfg.Identity, cfg.TrustStore, signal.Handlers{
		OnAuthenticated:     n.onCoordAuth,
		OnDisconnected:      n.onCoordDisconnected,
		OnPeerOnline:        n.onPeerOnline,
		OnPeerOffline:       n.onPeerOffline,
		OnPublicRoster:      n.onPublicRoster,
		OnPublicPeerOnline:  n.onPublicPeerOnline,
		OnPublicPeerOffline: n.onPublicPeerOffline,
		OnPeerStats:         cfg.OnPeerStats,
		OnDialOffer:         n.onDialOffer,
		OnPublicDialOffer:   n.onPublicDialOffer,
		AllowPublicOffers:   func() bool { return n.exitEnabled.Load() && n.publicExit.Load() },
		AllowFriendAccepts:  n.hasActiveFriendInvites,
		LookupPublicPeer:    n.lookupPublicPeer,
		OnDialAnswer:        n.onDialAnswer,
		OnSignalError:       n.onSignalError,
		OnFriendAccept:      n.onFriendAccept,
		OnFriendAck:         n.onFriendAck,
		OnThanksReceived:    cfg.OnThanksReceived,
		OnThanksDetail:      cfg.OnThanksDetail,
	})

	// Start QUIC listener accept loop (for inbound trusted Exit clients).
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		_ = n.exitSrv.ServeListener(ctx, quicLn)
	}()
	go n.telemetryLoop()

	return n, nil
}

// LocalUDPPort returns the local UDP port shared by STUN, Hole Punching, and QUIC.
func (n *Node) LocalUDPPort() int {
	if ua, ok := n.mux.LocalAddr().(*net.UDPAddr); ok {
		return ua.Port
	}
	return 0
}

// StartCoordinator connects to the Coordinator WSS endpoint and maintains automatic reconnection & heartbeats.
func (n *Node) StartCoordinator(wsURL, inviteToken string) error {
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return err
	}
	n.metaMu.Lock()
	n.coordURL = wsURL
	n.coordHost = parsed.Hostname()
	n.inviteTok = inviteToken
	n.metaMu.Unlock()

	n.wg.Add(1)
	go n.coordReconnectLoop()
	return nil
}

// Close shuts down the Node cleanly (broadcasting DRAIN if seeding).
func (n *Node) Close() error {
	if n.exitEnabled.Swap(false) {
		n.exitSrv.BroadcastDrain(3000, proxy.DrainShutdown)
	}
	n.DetachTUN()
	n.StopSOCKS5()
	n.poolMgr.Close()
	n.sigCli.Close()
	n.cancel()
	_ = n.quicLn.Close()
	_ = n.quicTr.Close()
	err := n.mux.Close()
	n.wg.Wait()
	return err
}

// --- Trust Store ---

func (n *Node) UpsertTrustedPeer(p tpcrypto.TrustedPeer) error {
	if err := n.trust.Upsert(p); err != nil {
		return err
	}
	go n.syncWatchPeers()
	return nil
}

func (n *Node) RevokePeer(peerID string) {
	n.trust.Revoke(peerID)
	n.pubMu.Lock()
	delete(n.publicAdmissions, peerID)
	delete(n.publicPeers, peerID)
	n.pubMu.Unlock()
	n.friendMu.Lock()
	delete(n.pendingPairAcks, peerID)
	n.friendMu.Unlock()
	n.exitSrv.KickPeer(peerID, 0x20, "peer revoked")
	go n.syncWatchPeers()
}

// BlockRevokedPeer adds peerID to the local revocation denylist (surviving restarts
// even when the peer is no longer in the active friends list, per RFC-0001 §3.2.4).
func (n *Node) BlockRevokedPeer(peerID string) {
	if peerID == "" {
		return
	}
	n.RevokePeer(peerID)
}

// SetLocalSubnets updates the dynamic Anti-SSRF LAN blocklist with platform-supplied
// interface prefixes (e.g. Android LinkProperties IPv4/IPv6 /64 subnets).
func (n *Node) SetLocalSubnets(cidrs []string) {
	if n.blocklist == nil {
		return
	}
	n.blocklist.SetExplicitCIDRs(cidrs)
	n.blocklist.RefreshFromOS()
}

// SetDailyUsedBytes seeds the exit daily volume quota counter from persisted storage.
func (n *Node) SetDailyUsedBytes(bytes int64) {
	n.limiter.SetUsedTodayBytes(bytes)
}

// RegisterFriendInvite registers a locally generated one-time pairing secret so that
// a friend redeeming our telepat:// link is automatically mutually added to our Trust Store.
func (n *Node) RegisterFriendInvite(token string, expiresAtSec int64) {
	if len(token) < 16 {
		return
	}
	now := time.Now().Unix()
	if expiresAtSec <= now {
		return
	}
	n.friendMu.Lock()
	for k, exp := range n.friendInvites {
		if exp <= now {
			delete(n.friendInvites, k)
		}
	}
	if len(n.friendInvites) >= 64 {
		// Evict earliest-expiring token to keep memory bounded.
		var oldestKey string
		var oldestExp int64
		for k, exp := range n.friendInvites {
			if oldestKey == "" || exp < oldestExp {
				oldestKey = k
				oldestExp = exp
			}
		}
		if oldestKey != "" {
			delete(n.friendInvites, oldestKey)
		}
	}
	n.friendInvites[token] = expiresAtSec
	n.friendMu.Unlock()
}

// SendFriendAccept sends an E2E-encrypted mutual pairing acceptance (with offline mailbox queuing)
// to a friend whose telepat:// invite link we just imported, and retries automatically until friend_ack arrives.
func (n *Node) SendFriendAccept(targetPeerID, token string) error {
	if targetPeerID == "" || targetPeerID == n.id.PeerID || len(token) < 16 {
		return errors.New("invalid friend accept arguments")
	}
	n.friendMu.Lock()
	n.pendingPairAcks[targetPeerID] = token
	n.friendMu.Unlock()

	n.metaMu.RLock()
	up := n.coordUp
	n.metaMu.RUnlock()
	if !up {
		return nil
	}
	return n.dispatchFriendAccept(targetPeerID, token)
}

func (n *Node) hasActiveFriendInvites() bool {
	now := time.Now().Unix()
	n.friendMu.Lock()
	defer n.friendMu.Unlock()
	for k, exp := range n.friendInvites {
		if exp <= now {
			delete(n.friendInvites, k)
		}
	}
	return len(n.friendInvites) > 0
}

func (n *Node) dispatchFriendAccept(targetPeerID, token string) error {
	rec, ok := n.trust.Get(targetPeerID)
	if !ok || rec.Revoked || len(rec.EKPub) != 32 {
		return errors.New("target peer not in trust store")
	}
	n.metaMu.RLock()
	selfName := n.displayName
	selfCountry := n.country
	n.metaMu.RUnlock()

	msg := signal.SealedSignal{
		Kind:        "friend_accept",
		InviteToken: token,
		DisplayName: selfName,
		Country:     signal.SanitizeCountry(selfCountry),
		TSMS:        time.Now().UnixMilli(),
	}
	return n.sigCli.SendSealedWithOptions(n.ctx, targetPeerID, rec.EKPub, true, true, msg)
}

func (n *Node) flushPendingFriendAccepts() {
	n.friendMu.Lock()
	if len(n.pendingPairAcks) == 0 {
		n.friendMu.Unlock()
		return
	}
	snapshot := make(map[string]string, len(n.pendingPairAcks))
	for pid, tok := range n.pendingPairAcks {
		snapshot[pid] = tok
	}
	n.friendMu.Unlock()

	for pid, tok := range snapshot {
		_ = n.dispatchFriendAccept(pid, tok)
	}
}

func (n *Node) onFriendAccept(sender signal.SenderKeys, msg signal.SealedSignal) {
	if sender.PeerID == "" || sender.PeerID == n.id.PeerID {
		return
	}
	// Locally revoked peers are never re-added automatically.
	if n.trust.IsRevoked(sender.PeerID) {
		return
	}
	if existing, ok := n.trust.Get(sender.PeerID); ok {
		if existing.Revoked {
			return
		}
		// Already trusted: idempotently acknowledge so sender stops retrying.
		_ = n.sigCli.SendSealedWithOptions(n.ctx, sender.PeerID, existing.EKPub, false, true, signal.SealedSignal{
			Kind: "friend_ack",
			TSMS: time.Now().UnixMilli(),
		})
		return
	}

	if len(msg.InviteToken) < 16 {
		return
	}

	now := time.Now().Unix()
	var matchedToken string
	n.friendMu.Lock()
	for tok, exp := range n.friendInvites {
		if exp <= now {
			delete(n.friendInvites, tok)
			continue
		}
		if len(tok) == len(msg.InviteToken) && subtle.ConstantTimeCompare([]byte(tok), []byte(msg.InviteToken)) == 1 {
			matchedToken = tok
		}
	}
	if matchedToken != "" {
		delete(n.friendInvites, matchedToken)
	}
	n.friendMu.Unlock()

	if matchedToken == "" {
		return
	}

	friendName := signal.SanitizeDisplayName(msg.DisplayName)
	if friendName == "" {
		friendName = "Friend"
	}
	tp := tpcrypto.TrustedPeer{
		PeerID:             sender.PeerID,
		IKPub:              append(ed25519.PublicKey(nil), sender.IKPub...),
		IKPubB64:           tpcrypto.EncodeB64(sender.IKPub),
		EKPub:              append([]byte(nil), sender.EKPub...),
		EKPubB64:           tpcrypto.EncodeB64(sender.EKPub),
		EKValidUntil:       sender.EKValidUntil,
		EKSigB64:           tpcrypto.EncodeB64(sender.EKSig),
		Name:               friendName,
		CanUseAsExit:       true,
		CanConnectAsClient: true,
		MaxStreams:         256,
		Revoked:            false,
	}
	if err := n.trust.Upsert(tp); err != nil {
		return
	}
	if cc := signal.SanitizeCountry(msg.Country); cc != "" {
		n.pubMu.Lock()
		n.trustedCountry[sender.PeerID] = cc
		n.pubMu.Unlock()
	}
	go n.syncWatchPeers()

	if n.cfg.OnFriendAdded != nil {
		n.cfg.OnFriendAdded(tp, matchedToken)
	}

	_ = n.sigCli.SendSealedWithOptions(n.ctx, sender.PeerID, sender.EKPub, false, true, signal.SealedSignal{
		Kind: "friend_ack",
		TSMS: time.Now().UnixMilli(),
	})
}

func (n *Node) onFriendAck(fromPeerID string, _ signal.SealedSignal) {
	n.friendMu.Lock()
	_, had := n.pendingPairAcks[fromPeerID]
	delete(n.pendingPairAcks, fromPeerID)
	n.friendMu.Unlock()

	if had && n.cfg.OnFriendPaired != nil {
		n.cfg.OnFriendPaired(fromPeerID)
	}
}

// --- Client VPN & TUN / SOCKS5 ---

func (n *Node) EnableClient(targetPeerID, countryHint string) {
	n.poolMgr.Enable(targetPeerID, countryHint)
}

func (n *Node) EnableClientWithScope(targetPeerID, countryHint string, allowPublicIfAuto bool) {
	n.poolMgr.EnableWithScope(targetPeerID, countryHint, allowPublicIfAuto)
}

func (n *Node) SwitchPeer(targetPeerID, countryHint string) bool {
	return n.poolMgr.SwitchPeer(targetPeerID, countryHint)
}

// CanConnectPeer reports whether targetPeerID (or any online exit if empty) is
// currently online and exit-ready.
func (n *Node) CanConnectPeer(targetPeerID string) bool {
	if targetPeerID != "" {
		return n.poolMgr.IsPeerOnlineExit(targetPeerID)
	}
	return n.poolMgr.HasOnlineExit(true)
}

func (n *Node) DisableClient() {
	n.poolMgr.Disable()
}

// AttachTUN attaches an L3 TUN ReadWriteCloser (Android VpnService tunFd or pipe) to gVisor netstack.
func (n *Node) AttachTUN(tun io.ReadWriteCloser, dropIPv6 bool) error {
	n.DetachTUN()
	br, err := netstack.NewBridge(n.ctx, tun, n.poolMgr, netstack.DefaultMTU, netstack.DefaultDNSIP, dropIPv6)
	if err != nil {
		return err
	}
	n.metaMu.Lock()
	n.bridge = br
	n.metaMu.Unlock()
	return nil
}

// DetachTUN closes the active gVisor TUN bridge if present.
func (n *Node) DetachTUN() {
	n.metaMu.Lock()
	br := n.bridge
	n.bridge = nil
	n.metaMu.Unlock()
	if br != nil {
		_ = br.Close()
	}
}

// --- Exit / Seeding Controls ---

// SetExitPolicy enables or gracefully disables Seeding (sending 10s DRAIN when disabling).
func (n *Node) SetExitPolicy(enabled bool, maxRateMbps int, dailyLimitMB int64, maxClients int, drainReason byte) {
	if maxRateMbps > 0 {
		n.limiter.Update(maxRateMbps, dailyLimitMB)
	} else {
		n.limiter.Update(15, dailyLimitMB)
	}
	if maxClients > 0 {
		n.maxClients.Store(int32(maxClients))
		n.exitSrv.SetMaxClients(maxClients)
	}
	wasEnabled := n.exitEnabled.Swap(enabled)
	if enabled {
		n.exitSrv.SetDraining(false)
	} else {
		n.clearPublicAdmissions()
		if wasEnabled {
			if drainReason == 0 {
				drainReason = proxy.DrainUserOff
			}
			n.exitSrv.BroadcastDrain(3000, drainReason)
		} else {
			n.exitSrv.SetDraining(true)
		}
	}
	go n.publishPresence()
}

// SetPublicExit enables or disables Open Sharing (advertising this exit node to anyone on the map).
// Turning it off while Exit is active gracefully drains ONLY RolePublic clients (friends stay connected!).
func (n *Node) SetPublicExit(enabled bool) {
	wasPublic := n.publicExit.Swap(enabled)
	if wasPublic && !enabled {
		n.clearPublicAdmissions()
		if n.exitEnabled.Load() {
			n.exitSrv.BroadcastDrainPublic(10000, proxy.DrainPublicOff)
		}
	}
	go n.publishPresence()
}

// SetDisplayName updates the user-chosen profile name advertised in signed PresenceDescriptor.
func (n *Node) SetDisplayName(name string) {
	safe := signal.SanitizeDisplayName(name)
	n.metaMu.Lock()
	changed := n.displayName != safe
	n.displayName = safe
	up := n.coordUp
	n.metaMu.Unlock()
	if changed && up {
		go n.publishPresence()
	}
}

// SetWatchPublic enables or disables subscribing to the public exit catalog on the Coordinator.
func (n *Node) SetWatchPublic(enabled bool) {
	n.watchPublic.Store(enabled)
	go n.syncWatchPublic()
}

// SetForeignVPN records whether outbound traffic is currently routed through a third-party VPN.
// When true, GatherLocalCandidates omits physical LAN/ISP IPv6 addresses to avoid asymmetric routing traps.
func (n *Node) SetForeignVPN(active bool) {
	n.overForeignVPN.Store(active)
}

func (n *Node) UpdateNetwork(netKind, localDNS string) {
	n.metaMu.Lock()
	if netKind != "" {
		n.netKind = netKind
	}
	n.metaMu.Unlock()
	if localDNS != "" {
		n.exitSrv.SetLocalDNS(localDNS)
	}
	if n.blocklist != nil {
		n.blocklist.RefreshFromOS()
	}
	go func() {
		n.probeSTUN()
		n.publishPresence()
	}()
}

// NotifyRouteChanged forces an immediate UDP socket rebind (when ephemeral), clears stale NAT state,
// and triggers Coordinator WSS reconnect + fresh Dual-Port STUN probing when the system's outbound
// route changes (e.g., third-party VPN start/stop/reconnect or Wi-Fi <-> cellular switch).
func (n *Node) NotifyRouteChanged() {
	if n.ctx.Err() != nil {
		return
	}
	n.routeGen.Add(1)
	// Clear stale NAT mapping immediately so we never advertise a pre-VPN/old-ISP endpoint.
	n.metaMu.Lock()
	started := n.coordURL != ""
	n.natRes = udpmux.NATResult{NATType: "unknown"}
	n.lastStunAt = time.Time{}
	n.stunFailCnt = 0
	n.metaMu.Unlock()

	if n.cfg.ListenUDPPort == 0 {
		_ = n.mux.Rebind()
	}
	n.poolMgr.OnLocalRouteChanged()
	if !started {
		return
	}
	select {
	case n.routeWakeCh <- struct{}{}:
	default:
	}
	if n.sigCli != nil {
		// Use CloseNow() so a blackholed old TCP socket tears down in 0ms instead of stalling 5s.
		n.sigCli.CloseNow()
	}
}

func (n *Node) UpdateBattery(pct int, charging bool) {
	n.batteryPct.Store(int32(pct))
	n.charging.Store(charging)
	go n.publishPresence()
}

func (n *Node) SendThanks(targetPeerID string) error {
	return n.sigCli.SendThanks(n.ctx, targetPeerID)
}

func (n *Node) RequestPeerStats() error {
	peers := n.trust.List()
	seen := make(map[string]struct{}, 64)
	ids := make([]string, 0, 64)
	add := func(id string) {
		if id == "" || len(ids) >= 64 {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	add(n.id.PeerID)
	for _, p := range peers {
		if !p.Revoked {
			add(p.PeerID)
		}
	}
	n.pubMu.RLock()
	for pid := range n.publicPeers {
		add(pid)
	}
	n.pubMu.RUnlock()
	return n.sigCli.RequestPeerStats(n.ctx, ids)
}

// Snapshot returns live telemetry counters for UI / FFI polling.
type Snapshot struct {
	CoordConnected bool   `json:"coord_connected"`
	Country        string `json:"country"`
	NATType        string `json:"nat_type"`
	TunnelState    string `json:"tunnel_state"`
	PrimaryPeerID  string `json:"primary_peer_id"`
	StandbyPeerID  string `json:"standby_peer_id"`
	RTTMS          int    `json:"rtt_ms"`
	VpnRXBytes     int64  `json:"vpn_rx_bytes"`
	VpnTXBytes     int64  `json:"vpn_tx_bytes"`
	ExitEnabled    bool                    `json:"exit_enabled"`
	PublicExit     bool                    `json:"public_exit"`
	SeededBytes    int64                   `json:"seeded_bytes"`
	SeededRXBytes  int64                   `json:"seeded_rx_bytes"`
	SeededTXBytes  int64                   `json:"seeded_tx_bytes"`
	ActiveClients  int                     `json:"active_clients"`
	PublicClients  int                     `json:"public_clients"`
	Clients        []proxy.ConnectedClient `json:"clients"`
}

func (n *Node) Snapshot() Snapshot {
	state, pID, sID, rtt, rx, tx := n.poolMgr.StateSnapshot()
	n.metaMu.RLock()
	coordUp := n.coordUp
	country := n.country
	natType := n.natRes.NATType
	n.metaMu.RUnlock()
	clients := n.exitSrv.ConnectedClientsSnapshot()
	return Snapshot{
		CoordConnected: coordUp,
		Country:        country,
		NATType:        natType,
		TunnelState:    state,
		PrimaryPeerID:  pID,
		StandbyPeerID:  sID,
		RTTMS:          rtt,
		VpnRXBytes:     rx,
		VpnTXBytes:     tx,
		ExitEnabled:    n.exitEnabled.Load(),
		PublicExit:     n.publicExit.Load(),
		SeededBytes:    n.exitSrv.SeededBytes(),
		SeededRXBytes:  n.exitSrv.SeededRxBytes(),
		SeededTXBytes:  n.exitSrv.SeededTxBytes(),
		ActiveClients:  len(clients),
		PublicClients:  n.exitSrv.PublicClients(),
		Clients:        clients,
	}
}

// Pool exposes the underlying Pool Manager (e.g. for direct testing of DialTCP/SendUDP/QueryDNS).
func (n *Node) Pool() *pool.Manager { return n.poolMgr }

// Exit exposes the underlying ExitServer.
func (n *Node) Exit() *proxy.ExitServer { return n.exitSrv }

// --- Coordinator Signaling & Hole Punching Internals ---

func (n *Node) coordReconnectLoop() {
	defer n.wg.Done()
	backoff := 500 * time.Millisecond
	for {
		n.metaMu.RLock()
		wsURL := n.coordURL
		inv := n.inviteTok
		n.metaMu.RUnlock()

		gen := n.routeGen.Load()
		err := n.sigCli.Connect(n.ctx, wsURL, inv)
		if err != nil {
			n.metaMu.Lock()
			n.coordUp = false
			n.metaMu.Unlock()
			if n.cfg.OnCoordinatorState != nil {
				n.cfg.OnCoordinatorState(false, "", err)
			}
		} else if n.routeGen.Load() != gen {
			// Route changed while WebSocket handshake was in-flight; reconnect immediately on the new route.
			n.sigCli.CloseNow()
			backoff = 500 * time.Millisecond
			continue
		} else {
			backoff = 500 * time.Millisecond
			// Maintain presence heartbeats until disconnected or node closed.
			n.presenceHeartbeatLoop()
		}

		select {
		case <-n.ctx.Done():
			return
		case <-n.routeWakeCh:
			backoff = 500 * time.Millisecond
		case <-time.After(backoff):
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		}
	}
}

func (n *Node) presenceHeartbeatLoop() {
	n.metaMu.RLock()
	downCh := n.coordDownCh
	n.metaMu.RUnlock()

	presTicker := time.NewTicker(45 * time.Second)
	stunTicker := time.NewTicker(stunKeepaliveInterval)
	defer presTicker.Stop()
	defer stunTicker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-downCh:
			return
		case <-stunTicker.C:
			// Keep mobile CGNAT / third-party VPN UDP pinhole alive & refresh NAT mapping while seeding.
			if n.exitEnabled.Load() {
				if n.keepaliveSTUN() {
					n.publishPresence()
				}
			}
		case <-presTicker.C:
			n.metaMu.RLock()
			up := n.coordUp
			n.metaMu.RUnlock()
			if !up {
				return
			}
			n.publishPresence()
		}
	}
}

func (n *Node) onCoordAuth(country string, stunPorts []int) {
	downCh := make(chan struct{})
	n.metaMu.Lock()
	n.coordUp = true
	n.coordDownCh = downCh
	n.country = country
	n.stunPorts = append([]int(nil), stunPorts...)
	n.metaMu.Unlock()

	if n.cfg.OnCoordinatorState != nil {
		n.cfg.OnCoordinatorState(true, country, nil)
	}
	gen := n.routeGen.Load()
	go func() {
		// Subscribe to rosters & clear transient cooldowns immediately without blocking behind STUN!
		n.syncWatchPeers()
		n.syncWatchPublic()
		n.flushPendingFriendAccepts()
		n.poolMgr.OnNetworkRecovered()
		_ = n.RequestPeerStats()

		ok := n.probeSTUN()
		if n.routeGen.Load() != gen {
			return
		}
		n.publishPresence()

		// When a third-party VPN has just raised tun0, its UDP path can finish
		// initializing 1-3s after WSS connects. Retry STUN briefly so natRes recovers automatically.
		if !ok {
			for _, wait := range []time.Duration{1500 * time.Millisecond, 3 * time.Second} {
				t := time.NewTimer(wait)
				select {
				case <-n.ctx.Done():
					t.Stop()
					return
				case <-downCh:
					t.Stop()
					return
				case <-t.C:
				}
				if n.routeGen.Load() != gen {
					return
				}
				if n.probeSTUN() {
					n.publishPresence()
					return
				}
			}
		}
	}()
}

func (n *Node) onCoordDisconnected(err error) {
	n.metaMu.Lock()
	n.coordUp = false
	if n.coordDownCh != nil {
		close(n.coordDownCh)
		n.coordDownCh = nil
	}
	n.metaMu.Unlock()
	n.pubMu.Lock()
	clear(n.publicPeers)
	n.pubMu.Unlock()
	n.poolMgr.OnCoordinatorDisconnected()
	if n.cfg.OnCoordinatorState != nil {
		n.cfg.OnCoordinatorState(false, "", err)
	}
}

func (n *Node) probeSTUN() bool {
	n.stunMu.Lock()
	defer n.stunMu.Unlock()

	gen := n.routeGen.Load()
	n.metaMu.RLock()
	host := n.coordHost
	ports := append([]int(nil), n.stunPorts...)
	n.metaMu.RUnlock()
	if host == "" || len(ports) == 0 {
		return false
	}
	addr1 := net.JoinHostPort(host, strconv.Itoa(ports[0]))
	addr2 := ""
	if len(ports) >= 2 {
		addr2 = net.JoinHostPort(host, strconv.Itoa(ports[1]))
	}
	pctx, cancel := context.WithTimeout(n.ctx, 3*time.Second)
	res, err := n.mux.ProbeDualPortSTUN(pctx, addr1, addr2)
	cancel()
	if n.routeGen.Load() != gen {
		return false
	}
	if err == nil {
		n.metaMu.Lock()
		n.natRes = res
		n.lastStunAt = time.Now()
		n.stunFailCnt = 0
		n.metaMu.Unlock()
		if n.blocklist != nil && res.Endpoint.IsValid() {
			n.blocklist.SetSelfExternalIPs([]netip.Addr{res.Endpoint.Addr()})
		}
		return true
	}
	n.metaMu.Lock()
	n.stunFailCnt++
	if n.stunFailCnt >= maxConsecutiveStunFailures {
		n.natRes = udpmux.NATResult{NATType: "unknown"}
		n.lastStunAt = time.Time{}
	}
	n.metaMu.Unlock()
	return false
}

func (n *Node) refreshSTUNIfStale(maxAge time.Duration) udpmux.NATResult {
	n.metaMu.RLock()
	res := n.natRes
	age := time.Since(n.lastStunAt)
	n.metaMu.RUnlock()
	if !res.Endpoint.IsValid() || age > maxAge {
		n.probeSTUN()
		n.metaMu.RLock()
		res = n.natRes
		n.metaMu.RUnlock()
	}
	return res
}

// keepaliveSTUN refreshes the UDP NAT pinhole and returns true if NAT classification/reachability changed
// (signaling the caller to publish updated presence).
func (n *Node) keepaliveSTUN() bool {
	gen := n.routeGen.Load()
	n.metaMu.RLock()
	host := n.coordHost
	ports := append([]int(nil), n.stunPorts...)
	prev := n.natRes
	n.metaMu.RUnlock()
	if host == "" || len(ports) == 0 {
		return false
	}
	// If we have no valid mapping or unknown NAT classification, run a full Dual-Port probe.
	if !prev.Endpoint.IsValid() || prev.NATType == "" || prev.NATType == "unknown" {
		return n.probeSTUN()
	}

	addr1 := net.JoinHostPort(host, strconv.Itoa(ports[0]))
	kctx, cancel := context.WithTimeout(n.ctx, 1800*time.Millisecond)
	ep, err := n.mux.KeepaliveSTUN(kctx, addr1)
	cancel()
	if n.routeGen.Load() != gen {
		return false
	}
	if err == nil && ep.IsValid() {
		ipChanged := ep.Addr() != prev.Endpoint.Addr()
		if ipChanged {
			// External IP changed (e.g., silent VPN/carrier handoff): re-classify NAT fully.
			return n.probeSTUN()
		}
		n.metaMu.Lock()
		n.natRes.Endpoint = ep
		n.lastStunAt = time.Now()
		n.stunFailCnt = 0
		n.metaMu.Unlock()
		if n.blocklist != nil {
			n.blocklist.SetSelfExternalIPs([]netip.Addr{ep.Addr()})
		}
		return false
	}

	n.metaMu.Lock()
	n.stunFailCnt++
	cleared := false
	if n.stunFailCnt >= maxConsecutiveStunFailures && n.natRes.Endpoint.IsValid() {
		n.natRes = udpmux.NATResult{NATType: "unknown"}
		n.lastStunAt = time.Time{}
		cleared = true
	}
	n.metaMu.Unlock()
	return cleared
}

func (n *Node) syncWatchPeers() {
	peers := n.trust.List()
	ids := make([]string, 0, len(peers))
	for _, p := range peers {
		if !p.Revoked {
			ids = append(ids, p.PeerID)
		}
	}
	if len(ids) > 0 {
		_ = n.sigCli.SendWatchPeers(n.ctx, ids)
	}
}

func (n *Node) syncWatchPublic() {
	_ = n.sigCli.SendWatchPublic(n.ctx, n.watchPublic.Load(), nil, 64)
}

func (n *Node) publishPresence() {
	n.metaMu.RLock()
	nat := n.natRes
	netKind := n.netKind
	displayName := n.displayName
	n.metaMu.RUnlock()

	hasIPv6 := nat.Endpoint.IsValid() && nat.Endpoint.Addr().Is6()
	active := n.exitSrv.ActiveClients()
	maxC := int(n.maxClients.Load())
	loadPct := 0
	if maxC > 0 {
		loadPct = min(100, (active*100)/maxC)
	}
	exitReady := n.exitEnabled.Load()
	pubExit := exitReady && n.publicExit.Load()
	_ = n.sigCli.SendPresence(
		n.ctx,
		exitReady,
		pubExit,
		displayName,
		nat.NATType,
		netKind,
		hasIPv6,
		n.charging.Load(),
		loadPct,
		active,
		maxC,
	)
}

func (n *Node) onPeerOnline(p signal.PeerPresence) {
	if cc := signal.SanitizeCountry(p.ObservedCountry); cc != "" {
		n.pubMu.Lock()
		n.trustedCountry[p.PeerID] = cc
		n.pubMu.Unlock()
	}
	n.poolMgr.UpdatePeerOnline(p)
	n.friendMu.Lock()
	pendingTok := n.pendingPairAcks[p.PeerID]
	n.friendMu.Unlock()
	if pendingTok != "" {
		go func() { _ = n.dispatchFriendAccept(p.PeerID, pendingTok) }()
	}
	if n.cfg.OnPeerOnline != nil {
		n.cfg.OnPeerOnline(p)
	}
}

func (n *Node) onPeerOffline(peerID, reason string) {
	n.poolMgr.OnPeerOfflineHint(peerID, reason)
	if n.cfg.OnPeerOffline != nil {
		n.cfg.OnPeerOffline(peerID, reason)
	}
}

func (n *Node) onPublicRoster(peers []signal.PeerPresence) {
	n.pubMu.Lock()
	next := make(map[string]signal.PeerPresence, len(peers))
	for _, p := range peers {
		if p.PeerID != n.id.PeerID && p.ExitReady && p.PublicExit {
			next[p.PeerID] = p
		}
	}
	n.publicPeers = next
	n.pubMu.Unlock()

	n.poolMgr.ReplacePublicRoster(peers)
	if n.cfg.OnPublicRoster != nil {
		n.cfg.OnPublicRoster(peers)
	}
	go func() { _ = n.RequestPeerStats() }()
}

func (n *Node) onPublicPeerOnline(p signal.PeerPresence) {
	if p.PeerID == n.id.PeerID {
		return
	}
	n.pubMu.Lock()
	if p.ExitReady && p.PublicExit {
		n.publicPeers[p.PeerID] = p
	} else {
		delete(n.publicPeers, p.PeerID)
	}
	n.pubMu.Unlock()

	n.poolMgr.UpdatePublicPeerOnline(p)
	if n.cfg.OnPublicPeerOnline != nil {
		n.cfg.OnPublicPeerOnline(p)
	}
	go func() { _ = n.RequestPeerStats() }()
}

func (n *Node) onPublicPeerOffline(peerID, reason string) {
	n.pubMu.Lock()
	delete(n.publicPeers, peerID)
	n.pubMu.Unlock()

	n.poolMgr.OnPublicPeerOffline(peerID, reason)
	if n.cfg.OnPublicPeerOffline != nil {
		n.cfg.OnPublicPeerOffline(peerID, reason)
	}
}

func (n *Node) lookupPublicPeer(peerID string) (signal.PeerPresence, bool) {
	n.pubMu.RLock()
	defer n.pubMu.RUnlock()
	p, ok := n.publicPeers[peerID]
	return p, ok
}

func (n *Node) authorizeIncomingPeer(peerID string, ikPub ed25519.PublicKey) (proxy.ClientRole, int, bool) {
	if n.trust.IsRevoked(peerID) {
		return proxy.RoleTrusted, 0, false
	}
	if rec, ok := n.trust.Get(peerID); ok {
		if rec.Revoked || !rec.CanConnectAsClient || !ikPub.Equal(rec.IKPub) {
			return proxy.RoleTrusted, 0, false
		}
		return proxy.RoleTrusted, rec.MaxStreams, true
	}
	if !n.exitEnabled.Load() || !n.publicExit.Load() {
		return proxy.RolePublic, 0, false
	}
	now := time.Now()
	n.pubMu.Lock()
	adm, ok := n.publicAdmissions[peerID]
	if ok && now.After(adm.expiresAt) {
		delete(n.publicAdmissions, peerID)
		ok = false
	}
	n.pubMu.Unlock()
	if !ok || !ikPub.Equal(adm.ikPub) {
		return proxy.RolePublic, 0, false
	}
	return proxy.RolePublic, 128, true
}

func (n *Node) admitPublicClient(peerID string, ikPub ed25519.PublicKey) bool {
	now := time.Now()
	n.pubMu.Lock()
	defer n.pubMu.Unlock()
	for pid, adm := range n.publicAdmissions {
		if now.After(adm.expiresAt) {
			delete(n.publicAdmissions, pid)
		}
	}
	if _, exists := n.publicAdmissions[peerID]; !exists && len(n.publicAdmissions) >= maxPendingPublicAdmissions {
		// Evict earliest-expiring pending admission instead of allowing a sybil burst to freeze slots.
		var oldestPID string
		var oldestExp time.Time
		for pid, adm := range n.publicAdmissions {
			if oldestPID == "" || adm.expiresAt.Before(oldestExp) {
				oldestPID = pid
				oldestExp = adm.expiresAt
			}
		}
		if oldestPID != "" {
			delete(n.publicAdmissions, oldestPID)
		}
	}
	n.publicAdmissions[peerID] = publicAdmission{
		ikPub:     append(ed25519.PublicKey(nil), ikPub...),
		expiresAt: now.Add(publicAdmissionTTL),
	}
	return true
}

func (n *Node) clearPublicAdmissions() {
	n.pubMu.Lock()
	clear(n.publicAdmissions)
	n.pubMu.Unlock()
}

func (n *Node) recordClientMeta(peerID, displayName, country string) {
	safeName := signal.SanitizeDisplayName(displayName)
	safeCC := signal.SanitizeCountry(country)
	now := time.Now()
	n.pubMu.Lock()
	for pid, m := range n.clientMeta {
		if now.Sub(m.updatedAt) > 10*time.Minute {
			delete(n.clientMeta, pid)
		}
	}
	if safeName != "" || safeCC != "" {
		if _, exists := n.clientMeta[peerID]; !exists && len(n.clientMeta) >= maxClientMetaEntries {
			var oldestPID string
			var oldestAt time.Time
			for pid, m := range n.clientMeta {
				if oldestPID == "" || m.updatedAt.Before(oldestAt) {
					oldestPID = pid
					oldestAt = m.updatedAt
				}
			}
			if oldestPID != "" {
				delete(n.clientMeta, oldestPID)
			}
		}
		n.clientMeta[peerID] = peerClientMeta{
			displayName: safeName,
			country:     safeCC,
			updatedAt:   now,
		}
	}
	n.pubMu.Unlock()
}

func (n *Node) allowIncomingOffer(peerID string, isTrusted bool) bool {
	n.offerRateMu.Lock()
	defer n.offerRateMu.Unlock()
	now := time.Now()

	if !isTrusted {
		elapsed := now.Sub(n.offerGlobalPubLast).Seconds()
		if elapsed > 0 {
			n.offerGlobalPubToken += elapsed * offerGlobalPublicPerSec
			if n.offerGlobalPubToken > offerGlobalPublicBurst {
				n.offerGlobalPubToken = offerGlobalPublicBurst
			}
			n.offerGlobalPubLast = now
		}
		if n.offerGlobalPubToken < 1.0 {
			return false
		}
	}

	st := n.offerPeerRates[peerID]
	if st == nil {
		if len(n.offerPeerRates) >= 512 {
			for pid, s := range n.offerPeerRates {
				if now.Sub(s.last) > 5*time.Minute {
					delete(n.offerPeerRates, pid)
				}
			}
			if len(n.offerPeerRates) >= 512 {
				var oldestPID string
				var oldestTime time.Time
				for pid, s := range n.offerPeerRates {
					if oldestPID == "" || s.last.Before(oldestTime) {
						oldestPID = pid
						oldestTime = s.last
					}
				}
				if oldestPID != "" {
					delete(n.offerPeerRates, oldestPID)
				}
			}
		}
		st = &offerRateState{tokens: offerPeerBurst, last: now}
		n.offerPeerRates[peerID] = st
	} else {
		elapsed := now.Sub(st.last).Seconds()
		if elapsed > 0 {
			st.tokens += elapsed * offerPeerRatePerSec
			if st.tokens > offerPeerBurst {
				st.tokens = offerPeerBurst
			}
			st.last = now
		}
	}
	if st.tokens < 1.0 {
		return false
	}
	st.tokens -= 1.0
	if !isTrusted {
		n.offerGlobalPubToken -= 1.0
	}
	return true
}

func (n *Node) punchCandidateFilter(isTrusted bool) punch.CandidateFilter {
	if isTrusted {
		// Trusted friends may connect directly over shared Wi-Fi LAN, but never to loopback (in prod),
		// multicast, broadcast, unspecified, or invalid ports.
		allowLoopback := n.cfg.AllowLoopbackForTesting
		return func(addr netip.Addr, port uint16) bool {
			if !addr.IsValid() || addr.Zone() != "" || port == 0 {
				return false
			}
			addr = addr.Unmap()
			if addr.IsLoopback() {
				return allowLoopback
			}
			if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
				return false
			}
			if addr.Is4() && (addr.As4()[0] == 0 || addr.As4()[0] >= 240) {
				return false
			}
			return true
		}
	}
	// Untrusted public clients: strictly enforce Anti-SSRF IP + port filter on hole punching
	// (allowing shared mobile CGNAT external IP on different ports while still blocking LAN & IPv6 /64).
	return func(addr netip.Addr, port uint16) bool {
		return n.egressFilter.IsAllowedPunchIP(addr) && n.egressFilter.IsAllowedPort(port)
	}
}

func (n *Node) lookupClientMeta(peerID string, role proxy.ClientRole) (displayName, country string) {
	if role == proxy.RoleTrusted {
		if rec, ok := n.trust.Get(peerID); ok && rec.Name != "" {
			displayName = rec.Name
		}
	}
	n.pubMu.RLock()
	meta, hasMeta := n.clientMeta[peerID]
	tc := n.trustedCountry[peerID]
	n.pubMu.RUnlock()

	if displayName == "" && hasMeta {
		displayName = meta.displayName
	}
	if hasMeta && meta.country != "" {
		country = meta.country
	} else if tc != "" {
		country = tc
	}
	return displayName, country
}

// dialPeer executes RFC-0001 §5 E2E-encrypted signaling -> HMAC UDP Hole Punching -> mTLS 1.3 QUIC Dial.
// Supports both Trusted Circle exits and verified opt-in Public Exit nodes.
func (n *Node) dialPeer(
	ctx context.Context,
	peerID string,
	active bool,
	onDrain func(graceMs uint16, reason byte),
	onDead func(reason string),
	onDatagram func(flowID uint32, from proxy.TargetAddr, payload []byte),
) (*proxy.PeerSession, error) {
	if peerID == n.id.PeerID {
		return nil, errors.New("cannot dial self")
	}
	if !n.poolMgr.IsPeerOnlineExit(peerID) {
		return nil, errors.New("peer is offline or not sharing")
	}

	var targetIK ed25519.PublicKey
	var targetEK []byte
	var isPublicTarget bool

	if peerRec, ok := n.trust.Get(peerID); ok {
		if peerRec.Revoked || !peerRec.CanUseAsExit || len(peerRec.EKPub) != 32 {
			return nil, errors.New("peer not trusted as exit")
		}
		targetIK = peerRec.IKPub
		targetEK = peerRec.EKPub
	} else if pub, ok := n.lookupPublicPeer(peerID); ok && pub.ExitReady && pub.PublicExit && len(pub.IKPub) == ed25519.PublicKeySize && len(pub.EKPub) == 32 {
		targetIK = pub.IKPub
		targetEK = pub.EKPub
		isPublicTarget = true
	} else {
		return nil, errors.New("peer not available as exit")
	}

	var sid [8]byte
	_, _ = rand.Read(sid[:])
	sidHex := hex.EncodeToString(sid[:])
	nonceA := make([]byte, 16)
	_, _ = rand.Read(nonceA)

	ansCh := make(chan signal.SealedSignal, 1)
	msgID := signal.NewMsgID()
	n.dialMu.Lock()
	n.pendingDials[sidHex] = ansCh
	n.pendingDialMsgs[msgID] = sidHex
	n.dialMu.Unlock()
	defer func() {
		n.dialMu.Lock()
		delete(n.pendingDials, sidHex)
		delete(n.pendingDialMsgs, msgID)
		n.dialMu.Unlock()
	}()

	// Refresh STUN mapping if stale so mobile/VPN NAT pinholes are fresh before punching.
	natRes := n.refreshSTUNIfStale(stunFreshnessWindow)
	// Never leak local LAN or loopback interface addresses to untrusted public exits.
	includeLocal := (!isPublicTarget && !n.overForeignVPN.Load()) || n.cfg.AllowLoopbackForTesting
	localCands := punch.GatherLocalCandidatesWithPolicy(n.LocalUDPPort(), natRes, includeLocal, n.cfg.AllowLoopbackForTesting)

	n.metaMu.RLock()
	selfName := n.displayName
	selfCountry := n.country
	n.metaMu.RUnlock()

	offer := signal.SealedSignal{
		Kind:        "dial_offer",
		SessionID:   sidHex,
		PunchNonceA: tpcrypto.EncodeB64(nonceA),
		Candidates:  localCands,
		DisplayName: selfName,
		Country:     signal.SanitizeCountry(selfCountry),
		TSMS:        time.Now().UnixMilli(),
	}
	if err := n.sigCli.SendSealedToKeyWithMsgID(ctx, msgID, peerID, targetEK, isPublicTarget, offer); err != nil {
		return nil, fmt.Errorf("send dial_offer: %w", err)
	}

	var answer signal.SealedSignal
	select {
	case answer = <-ansCh:
	case <-time.After(2500 * time.Millisecond):
		// A silent dial_answer timeout can indicate a half-open/blackholed Coordinator WSS;
		// probe immediately so dead WSS tears down & reconnects without waiting for the 10s ping tick.
		go n.sigCli.PingNow(n.ctx, 1500*time.Millisecond)
		return nil, errors.New("dial_answer timeout")
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if !answer.Accept {
		return nil, fmt.Errorf("exit rejected dial: %s", answer.RejectReason)
	}
	nonceB, err := tpcrypto.DecodeB64Exact(answer.PunchNonceB, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid punch_nonce_b: %w", err)
	}
	punchKey, err := tpcrypto.DerivePunchKey(n.id.EKPriv, targetEK, sid[:], nonceA, nonceB)
	if err != nil {
		return nil, err
	}

	winnerAddr, err := n.puncher.PunchWithPolicy(ctx, sid, punchKey, answer.Candidates, 0, false, n.punchCandidateFilter(!isPublicTarget))
	if err != nil {
		return nil, err
	}

	clientTLS, err := tpcrypto.BuildClientTLSConfigForKey(n.id, peerID, targetIK)
	if err != nil {
		return nil, err
	}
	quicConn, err := n.quicTr.Dial(ctx, winnerAddr, clientTLS, defaultQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("quic mTLS dial %s: %w", winnerAddr, err)
	}

	sess, err := proxy.NewPeerSession(n.ctx, peerID, quicConn, active, onDrain, onDead, onDatagram)
	if err != nil {
		_ = quicConn.CloseWithError(1, "control stream failed")
		return nil, err
	}
	return sess, nil
}

func (n *Node) onDialOffer(fromPeerID string, offer signal.SealedSignal) {
	peerRec, ok := n.trust.Get(fromPeerID)
	if !ok || peerRec.Revoked || !peerRec.CanConnectAsClient || len(peerRec.EKPub) != 32 {
		_ = n.sigCli.SendSealed(n.ctx, fromPeerID, signal.SealedSignal{
			Kind:         "dial_answer",
			SessionID:    offer.SessionID,
			Accept:       false,
			RejectReason: "not_authorized",
			TSMS:         time.Now().UnixMilli(),
		})
		return
	}
	n.handleVerifiedDialOffer(fromPeerID, peerRec.IKPub, peerRec.EKPub, true, offer)
}

func (n *Node) onPublicDialOffer(sender signal.SenderKeys, offer signal.SealedSignal) {
	if !n.exitEnabled.Load() || !n.publicExit.Load() {
		_ = n.sigCli.SendSealedToKey(n.ctx, sender.PeerID, sender.EKPub, false, signal.SealedSignal{
			Kind:         "dial_answer",
			SessionID:    offer.SessionID,
			Accept:       false,
			RejectReason: "public_disabled",
			TSMS:         time.Now().UnixMilli(),
		})
		return
	}
	// Locally revoked peers remain blocked even when Open Sharing is enabled.
	if n.trust.IsRevoked(sender.PeerID) {
		_ = n.sigCli.SendSealedToKey(n.ctx, sender.PeerID, sender.EKPub, false, signal.SealedSignal{
			Kind:         "dial_answer",
			SessionID:    offer.SessionID,
			Accept:       false,
			RejectReason: "not_authorized",
			TSMS:         time.Now().UnixMilli(),
		})
		return
	}
	n.handleVerifiedDialOffer(sender.PeerID, sender.IKPub, sender.EKPub, false, offer)
}

func (n *Node) handleVerifiedDialOffer(fromPeerID string, remoteIK ed25519.PublicKey, remoteEK []byte, isTrusted bool, offer signal.SealedSignal) {
	reject := func(reason string) {
		_ = n.sigCli.SendSealedToKey(n.ctx, fromPeerID, remoteEK, false, signal.SealedSignal{
			Kind:         "dial_answer",
			SessionID:    offer.SessionID,
			Accept:       false,
			RejectReason: reason,
			TSMS:         time.Now().UnixMilli(),
		})
	}
	if !n.exitEnabled.Load() {
		reject("exit_disabled")
		return
	}
	if !n.allowIncomingOffer(fromPeerID, isTrusted) {
		reject("rate_limited")
		return
	}
	if !isTrusted && n.exitSrv.ActiveClients() >= int(n.maxClients.Load()) {
		reject("max_clients")
		return
	}
	if isTrusted && n.exitSrv.ActiveClients() >= int(n.maxClients.Load()) && n.exitSrv.PublicClients() == 0 {
		reject("max_clients")
		return
	}

	sidBytes, err1 := hex.DecodeString(offer.SessionID)
	nonceA, err2 := tpcrypto.DecodeB64Exact(offer.PunchNonceA, 16)
	if err1 != nil || len(sidBytes) != 8 || err2 != nil {
		reject("bad_offer")
		return
	}
	var sid [8]byte
	copy(sid[:], sidBytes)

	nonceB := make([]byte, 16)
	_, _ = rand.Read(nonceB)
	punchKey, err := tpcrypto.DerivePunchKey(n.id.EKPriv, remoteEK, sid[:], nonceA, nonceB)
	if err != nil {
		reject("crypto_error")
		return
	}

	if !isTrusted {
		if !n.admitPublicClient(fromPeerID, remoteIK) {
			reject("busy")
			return
		}
	}
	// Remember E2E display_name & country hint from DIAL_OFFER for Exit's connected clients view.
	n.recordClientMeta(fromPeerID, offer.DisplayName, offer.Country)

	// Ensure our external NAT mapping is fresh before advertising candidates (critical on cellular CGNAT / VPN!).
	natRes := n.refreshSTUNIfStale(stunFreshnessWindow)
	// Never leak local LAN/IPv6/loopback interface addresses to untrusted public clients.
	includeLocal := (isTrusted && !n.overForeignVPN.Load()) || n.cfg.AllowLoopbackForTesting
	localCands := punch.GatherLocalCandidatesWithPolicy(n.LocalUDPPort(), natRes, includeLocal, n.cfg.AllowLoopbackForTesting)

	answer := signal.SealedSignal{
		Kind:         "dial_answer",
		SessionID:    offer.SessionID,
		PunchNonceB:  tpcrypto.EncodeB64(nonceB),
		Candidates:   localCands,
		Accept:       true,
		PunchDelayMS: 40,
		TSMS:         time.Now().UnixMilli(),
	}
	if err := n.sigCli.SendSealedToKey(n.ctx, fromPeerID, remoteEK, false, answer); err != nil {
		return
	}

	// Synchronized hole punching on Exit side opens NAT pinhole for incoming Client QUIC Initial
	// and keeps responding with PUNCH_ACK during the short tail window.
	// Strictly filter remote candidates so an attacker cannot trigger UDP probes to LAN/loopback.
	candFilter := n.punchCandidateFilter(isTrusted)
	go func() {
		pctx, cancel := context.WithTimeout(n.ctx, 6*time.Second)
		defer cancel()
		_, _ = n.puncher.PunchWithPolicy(pctx, sid, punchKey, offer.Candidates, 40*time.Millisecond, true, candFilter)
	}()
}

func (n *Node) onDialAnswer(_ string, answer signal.SealedSignal) {
	n.dialMu.Lock()
	ch := n.pendingDials[answer.SessionID]
	n.dialMu.Unlock()
	if ch != nil {
		select {
		case ch <- answer:
		default:
		}
	}
}

func (n *Node) onSignalError(msgID, code, _ string) {
	n.dialMu.Lock()
	sidHex := n.pendingDialMsgs[msgID]
	var ch chan signal.SealedSignal
	if sidHex != "" {
		ch = n.pendingDials[sidHex]
	}
	n.dialMu.Unlock()
	if ch != nil {
		select {
		case ch <- signal.SealedSignal{
			Kind:         "dial_answer",
			SessionID:    sidHex,
			Accept:       false,
			RejectReason: "signal_" + code,
		}:
		default:
		}
	}
}

func (n *Node) telemetryLoop() {
	defer n.wg.Done()
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	var lastPeer string
	var lastRX, lastTX int64
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
			state, primaryID, _, rtt, rx, tx := n.poolMgr.StateSnapshot()
			if state != pool.StateConnected || primaryID == "" {
				lastPeer = ""
				continue
			}
			var dRX, dTX uint64
			if primaryID == lastPeer {
				if rx > lastRX {
					dRX = uint64(rx - lastRX)
				}
				if tx > lastTX {
					dTX = uint64(tx - lastTX)
				}
			}
			lastPeer = primaryID
			lastRX = rx
			lastTX = tx
			_ = n.sigCli.SendTelemetry(n.ctx, primaryID, dRX, dTX, 60, rtt, 0, true, "none")
		}
	}
}

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    256,
		MaxIncomingUniStreams: -1, // Protocol uses bidirectional streams only
		MaxIdleTimeout:        35 * time.Second,
		KeepAlivePeriod:       10 * time.Second,
		InitialPacketSize:     1200,
	}
}
