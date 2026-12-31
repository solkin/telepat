package pool

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/signal"
)

// RFC-0001 §7.1 Client tunnel states (Fail-Closed: tun0 never leaks on DEGRADED).
const (
	StateDisconnected = "DISCONNECTED"
	StateConnecting   = "CONNECTING"
	StateConnected    = "CONNECTED"
	StateDegraded     = "DEGRADED"
)

var (
	ErrTunnelDown = errors.New("tunnel disconnected or degraded (fail-closed)")
)

// DialFunc establishes a new authenticated mTLS 1.3 QUIC PeerSession to peerID.
type DialFunc func(
	ctx context.Context,
	peerID string,
	active bool,
	onDrain func(graceMs uint16, reason byte),
	onDead func(reason string),
	onDatagram func(flowID uint32, from proxy.TargetAddr, payload []byte),
) (*proxy.PeerSession, error)

// TelemetryFunc is called on periodic stats or session close so Node can report telemetry.
type TelemetryFunc func(targetPeerID string, rxBytes, txBytes uint64, rttMS int, punchOK bool, disconnectKind string)

// StateCallback notifies listeners of state or primary/standby transitions.
type StateCallback func(state, primaryPeerID, standbyPeerID string, rttMS int, detail string)

// Config configures the Seamless Failover Pool Manager.
type Config struct {
	TrustStore     *tpcrypto.TrustStore
	Dial           DialFunc
	OnState        StateCallback
	OnDatagram     func(flowID uint32, from proxy.TargetAddr, payload []byte)
	OnFailover     func(oldPeerID, newPeerID string, hard bool)
	OnTelemetry       TelemetryFunc
	CooldownPeriod    time.Duration // Default 10s max hysteresis after repeated failures
	CountryReturnHold time.Duration // Default 20s standby stability hold before returning to preferred country
}

// Manager implements RFC-0001 §7 Seamless Failover:
// Primary + Hot Standby (< 50 ms swap), Graceful DRAIN (10s zero-drop TCP grace),
// Hard Failover (immediate RST + UDP rebind + in-flight DNS replay), and Fail-Closed protection.
type Manager struct {
	cfg Config

	mu               sync.Mutex
	enabled          bool
	allowPublic      bool // RFC-0001 INV-6: false when targeting a Trusted peer (no downgrade to Public!)
	state            string
	preferredPeerID  string
	preferredCountry string

	primary  *proxy.PeerSession
	standby  *proxy.PeerSession
	draining map[*proxy.PeerSession]*time.Timer

	roster       map[string]signal.PeerPresence // Trusted Circle presence
	publicRoster map[string]signal.PeerPresence // Opt-in Public Exit presence
	cooldown     map[string]time.Time
	failStreak   map[string]int
	dialing      map[string]bool
	retryTimer   *time.Timer
	returnTimer  *time.Timer
	standbyWait  chan struct{}

	baseRX atomic.Int64
	baseTX atomic.Int64

	parentCtx context.Context
	cancel    context.CancelFunc
}

func New(parentCtx context.Context, cfg Config) *Manager {
	if cfg.CooldownPeriod <= 0 {
		cfg.CooldownPeriod = 10 * time.Second
	}
	if cfg.CountryReturnHold <= 0 {
		cfg.CountryReturnHold = 20 * time.Second
	}
	ctx, cancel := context.WithCancel(parentCtx)
	return &Manager{
		cfg:          cfg,
		state:        StateDisconnected,
		draining:     make(map[*proxy.PeerSession]*time.Timer),
		roster:       make(map[string]signal.PeerPresence),
		publicRoster: make(map[string]signal.PeerPresence),
		cooldown:     make(map[string]time.Time),
		failStreak:   make(map[string]int),
		dialing:      make(map[string]bool),
		standbyWait:  make(chan struct{}),
		parentCtx:    ctx,
		cancel:       cancel,
	}
}

// Close shuts down the pool manager and closes all active/draining sessions.
func (m *Manager) Close() {
	m.Disable()
	m.cancel()
}

// Enable activates the client tunnel toward targetPeerID (or best peer in countryHint).
// Trust scope follows RFC-0001 INV-6: targeting a Trusted peer keeps failover strictly Trusted-only;
// targeting a Public peer (not in TrustStore) enables Public failover.
func (m *Manager) Enable(targetPeerID, countryHint string) {
	m.EnableWithScope(targetPeerID, countryHint, false)
}

// EnableWithScope activates the client tunnel with optional explicit allowPublic fallback when targetPeerID is empty.
func (m *Manager) EnableWithScope(targetPeerID, countryHint string, allowPublicIfAuto bool) {
	m.mu.Lock()
	m.enabled = true
	m.preferredPeerID = targetPeerID
	m.preferredCountry = m.resolveCountryLocked(targetPeerID, countryHint)
	m.allowPublic = m.resolveAllowPublicLocked(targetPeerID, allowPublicIfAuto)
	if m.primary == nil {
		m.state = StateConnecting
	}
	m.mu.Unlock()

	m.notifyState("connecting")
	m.reconcileAsync()
}

// SwitchPeer seamlessly moves to a new user-selected Exit peer.
// Returns false without dialing or modifying the active session if targetPeerID
// is offline / not exit-ready (unless already active as Primary or Hot Standby).
func (m *Manager) SwitchPeer(targetPeerID, countryHint string) bool {
	m.mu.Lock()
	if !m.enabled || targetPeerID == "" {
		m.mu.Unlock()
		return false
	}
	alreadyPrimary := m.primary != nil && m.primary.PeerID == targetPeerID && !m.primary.IsDraining() && !m.primary.IsClosed()
	alreadyStandby := m.standby != nil && m.standby.PeerID == targetPeerID && !m.standby.IsDraining() && !m.standby.IsClosed()
	if !alreadyPrimary && !alreadyStandby && !m.isPeerOnlineExitLocked(targetPeerID) {
		m.mu.Unlock()
		return false
	}
	m.preferredPeerID = targetPeerID
	m.preferredCountry = m.resolveCountryLocked(targetPeerID, countryHint)
	m.allowPublic = m.resolveAllowPublicLocked(targetPeerID, false)
	// If switching back to Trusted-only scope, drop any Public hot standby (INV-6).
	var dropStandby *proxy.PeerSession
	if !m.allowPublic && m.standby != nil && !m.isTrustedExit(m.standby.PeerID) {
		dropStandby = m.standby
		m.standby = nil
	}
	// If already on targetPeerID, nothing to do.
	if alreadyPrimary {
		m.mu.Unlock()
		if dropStandby != nil {
			dropStandby.Close("trust scope narrowed")
		}
		return true
	}
	// If targetPeerID is already our Hot Standby, promote in < 50 ms!
	if alreadyStandby {
		old := m.primary
		m.stopReturnTimerLocked()
		m.primary = m.standby
		m.standby = nil
		m.primary.SetActive(true)
		m.state = StateConnected
		if old != nil {
			m.retireToDrainingLocked(old, 10*time.Second)
		}
		m.signalPrimaryReadyLocked()
		m.mu.Unlock()
		if dropStandby != nil {
			dropStandby.Close("trust scope narrowed")
		}
		m.notifyState("switched to hot standby")
		if m.cfg.OnFailover != nil && old != nil {
			go m.cfg.OnFailover(old.PeerID, targetPeerID, false)
		}
		m.reconcileAsync()
		return true
	}
	m.mu.Unlock()
	if dropStandby != nil {
		dropStandby.Close("trust scope narrowed")
	}

	// Otherwise dial targetPeerID in background and swap seamlessly once ready.
	go m.dialAndPromote(targetPeerID)
	return true
}

// IsPeerOnlineExit reports whether peerID currently has live ExitReady presence
// and is authorized to be used as an exit node.
func (m *Manager) IsPeerOnlineExit(peerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isPeerOnlineExitLocked(peerID)
}

// HasOnlineExit reports whether at least one online ExitReady peer is available.
func (m *Manager) HasOnlineExit(allowPublic bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for pid, p := range m.roster {
		if m.isTrustedExit(pid) && p.ExitReady {
			return true
		}
	}
	if allowPublic {
		for pid, p := range m.publicRoster {
			if !p.ExitReady || !p.PublicExit {
				continue
			}
			if m.cfg.TrustStore != nil {
				if rec, exists := m.cfg.TrustStore.Get(pid); exists && rec.Revoked {
					continue
				}
			}
			return true
		}
	}
	return false
}

// OnCoordinatorDisconnected clears cached presence rosters so stale offline peers
// cannot be newly dialed while disconnected from the Coordinator, without disturbing
// any already-established direct P2P QUIC sessions (RFC-0001 INV-2).
func (m *Manager) OnCoordinatorDisconnected() {
	m.mu.Lock()
	clear(m.roster)
	clear(m.publicRoster)
	m.mu.Unlock()
}

func (m *Manager) isPeerOnlineExitLocked(peerID string) bool {
	if peerID == "" {
		return false
	}
	if m.cfg.TrustStore != nil {
		if rec, exists := m.cfg.TrustStore.Get(peerID); exists {
			if rec.Revoked || !rec.CanUseAsExit {
				return false
			}
			if p, ok := m.roster[peerID]; ok && p.ExitReady {
				return true
			}
			if p, ok := m.publicRoster[peerID]; ok && p.ExitReady && p.PublicExit {
				return true
			}
			return false
		}
	}
	p, ok := m.publicRoster[peerID]
	return ok && p.ExitReady && p.PublicExit
}

func (m *Manager) isTrustedExit(peerID string) bool {
	if peerID == "" || m.cfg.TrustStore == nil {
		return false
	}
	rec, ok := m.cfg.TrustStore.Get(peerID)
	return ok && !rec.Revoked && rec.CanUseAsExit
}

func (m *Manager) resolveAllowPublicLocked(targetPeerID string, allowPublicIfAuto bool) bool {
	if targetPeerID == "" {
		return allowPublicIfAuto
	}
	if m.isTrustedExit(targetPeerID) {
		return false
	}
	return true
}

func (m *Manager) peerCountryLocked(peerID string) string {
	if peerID == "" {
		return ""
	}
	if p, ok := m.roster[peerID]; ok {
		if cc := NormalizeCountry(p.ObservedCountry); cc != "" {
			return cc
		}
	}
	if p, ok := m.publicRoster[peerID]; ok {
		if cc := NormalizeCountry(p.ObservedCountry); cc != "" {
			return cc
		}
	}
	return ""
}

func (m *Manager) resolveCountryLocked(targetPeerID, countryHint string) string {
	if cc := NormalizeCountry(countryHint); cc != "" {
		return cc
	}
	return m.peerCountryLocked(targetPeerID)
}

func (m *Manager) targetCountryLocked() string {
	if m.preferredCountry != "" {
		return m.preferredCountry
	}
	if cc := m.peerCountryLocked(m.preferredPeerID); cc != "" {
		return cc
	}
	if m.primary != nil {
		return m.peerCountryLocked(m.primary.PeerID)
	}
	return ""
}

func (m *Manager) maybeAnchorCountryLocked(peerID, observedCountry string) {
	if m.preferredCountry != "" {
		return
	}
	cc := NormalizeCountry(observedCountry)
	if cc == "" {
		return
	}
	if peerID == m.preferredPeerID || (m.primary != nil && m.primary.PeerID == peerID) {
		m.preferredCountry = cc
	}
}

// Disable gracefully shuts down all client sessions.
func (m *Manager) Disable() {
	m.mu.Lock()
	m.enabled = false
	m.allowPublic = false
	m.preferredPeerID = ""
	m.preferredCountry = ""
	m.state = StateDisconnected
	if m.retryTimer != nil {
		m.retryTimer.Stop()
		m.retryTimer = nil
	}
	m.stopReturnTimerLocked()
	m.signalPrimaryReadyLocked()
	oldPrimary := m.primary
	oldStandby := m.standby
	m.primary = nil
	m.standby = nil
	var oldDraining []*proxy.PeerSession
	for s, t := range m.draining {
		t.Stop()
		oldDraining = append(oldDraining, s)
		delete(m.draining, s)
	}
	m.mu.Unlock()

	if oldPrimary != nil {
		m.recordClosedStats(oldPrimary, "graceful_drain")
		oldPrimary.Close("user disabled vpn")
	}
	if oldStandby != nil {
		m.recordClosedStats(oldStandby, "graceful_drain")
		oldStandby.Close("user disabled vpn")
	}
	for _, s := range oldDraining {
		m.recordClosedStats(s, "graceful_drain")
		s.Close("user disabled vpn")
	}
	m.notifyState("disconnected")
}

// UpdatePeerOnline registers a locally verified trusted peer presence from Coordinator.
func (m *Manager) UpdatePeerOnline(p signal.PeerPresence) {
	m.mu.Lock()
	m.roster[p.PeerID] = p
	m.maybeAnchorCountryLocked(p.PeerID, p.ObservedCountry)
	enabled := m.enabled
	m.mu.Unlock()

	if enabled {
		m.reconcileAsync()
	}
}

// ReplacePublicRoster replaces the verified opt-in public exit roster snapshot.
func (m *Manager) ReplacePublicRoster(peers []signal.PeerPresence) {
	m.mu.Lock()
	next := make(map[string]signal.PeerPresence, len(peers))
	for _, p := range peers {
		if p.ExitReady && p.PublicExit {
			next[p.PeerID] = p
			m.maybeAnchorCountryLocked(p.PeerID, p.ObservedCountry)
		}
	}
	m.publicRoster = next
	enabled := m.enabled && m.allowPublic
	m.mu.Unlock()

	if enabled {
		m.reconcileAsync()
	}
}

// UpdatePublicPeerOnline registers a locally verified opt-in public exit peer.
func (m *Manager) UpdatePublicPeerOnline(p signal.PeerPresence) {
	m.mu.Lock()
	if p.ExitReady && p.PublicExit {
		m.publicRoster[p.PeerID] = p
		m.maybeAnchorCountryLocked(p.PeerID, p.ObservedCountry)
	} else {
		delete(m.publicRoster, p.PeerID)
	}
	enabled := m.enabled && m.allowPublic
	m.mu.Unlock()

	if enabled {
		m.reconcileAsync()
	}
}

// OnPublicPeerOffline removes a peer from the public exit catalog and probes any active public session.
func (m *Manager) OnPublicPeerOffline(peerID, reason string) {
	m.mu.Lock()
	delete(m.publicRoster, peerID)
	var sess *proxy.PeerSession
	if !m.isTrustedExit(peerID) {
		if m.primary != nil && m.primary.PeerID == peerID {
			sess = m.primary
		} else if m.standby != nil && m.standby.PeerID == peerID {
			sess = m.standby
		}
	}
	m.mu.Unlock()

	if sess == nil {
		return
	}
	go func() {
		if sess.ProbeAlive(1500 * time.Millisecond) {
			return
		}
		m.handleSessionDead(sess, "verified public peer offline: "+reason)
	}()
}

// OnPeerOfflineHint handles Coordinator PEER_OFFLINE per RFC-0001 §3.2 (INV-2 Zero-Trust):
// Never blindly trust Coordinator! Probe our live QUIC session directly before failing over.
func (m *Manager) OnPeerOfflineHint(peerID, reason string) {
	m.mu.Lock()
	delete(m.roster, peerID)
	var sess *proxy.PeerSession
	if m.primary != nil && m.primary.PeerID == peerID {
		sess = m.primary
	} else if m.standby != nil && m.standby.PeerID == peerID {
		sess = m.standby
	}
	m.mu.Unlock()

	if sess == nil {
		return
	}
	go func() {
		// Direct P2P verification over QUIC Control Stream:
		if sess.ProbeAlive(1500 * time.Millisecond) {
			return // Coordinator lied or lost WSS only; direct P2P tunnel is alive!
		}
		m.handleSessionDead(sess, "verified peer offline: "+reason)
	}()
}

// StateSnapshot returns current tunnel state, active peer IDs, RTT, and cumulative RX/TX bytes.
func (m *Manager) StateSnapshot() (state, primaryID, standbyID string, rttMS int, rxBytes, txBytes int64) {
	m.mu.Lock()
	state = m.state
	var pRX, pTX int64
	if m.primary != nil {
		primaryID = m.primary.PeerID
		rttMS = m.primary.RTTMS()
		pRX += m.primary.RXBytes()
		pTX += m.primary.TXBytes()
	}
	if m.standby != nil {
		standbyID = m.standby.PeerID
		pRX += m.standby.RXBytes()
		pTX += m.standby.TXBytes()
	}
	for s := range m.draining {
		pRX += s.RXBytes()
		pTX += s.TXBytes()
	}
	m.mu.Unlock()
	return state, primaryID, standbyID, rttMS, m.baseRX.Load() + pRX, m.baseTX.Load() + pTX
}

// --- L4 Router methods used by netstack / SOCKS5 ---

// OnNetworkRecovered clears transient peer cooldowns (e.g. after local radio recovery,
// route switch, or Coordinator reconnect) and triggers immediate reconciliation.
func (m *Manager) OnNetworkRecovered() {
	m.mu.Lock()
	clear(m.cooldown)
	clear(m.failStreak)
	enabled := m.enabled
	m.mu.Unlock()
	if enabled {
		m.reconcileAsync()
	}
}

// OnLocalRouteChanged handles a local IP/interface handoff (e.g. Wi-Fi <-> LTE after mux.Rebind):
// clears transient cooldowns, immediately probes Primary & Standby to trigger 0-RTT QUIC Connection
// Migration (RFC 9000), and seamlessly promotes Standby or re-dials if migration is blocked by NAT.
func (m *Manager) OnLocalRouteChanged() {
	m.mu.Lock()
	clear(m.cooldown)
	clear(m.failStreak)
	enabled := m.enabled
	p := m.primary
	sb := m.standby
	m.mu.Unlock()
	if !enabled {
		return
	}
	if p == nil || p.IsClosed() {
		m.reconcileAsync()
		return
	}
	go m.probeAfterRouteChange(p, sb)
}

func (m *Manager) probeAfterRouteChange(p, sb *proxy.PeerSession) {
	// Immediately send PING over the rebound UDP socket so QUIC migrates to our new local IP:port.
	if p.ProbeAlive(650 * time.Millisecond) {
		if sb != nil && !sb.IsClosed() {
			go sb.ProbeAlive(650 * time.Millisecond)
		}
		m.reconcileAsync()
		return
	}
	// Primary did not migrate on the new path (e.g. strict NAT on seeder).
	// If Standby migrated cleanly, promote it right away; otherwise wake DPD and reconcile.
	if sb != nil && !sb.IsClosed() && !sb.IsDraining() && sb.ProbeAlive(650*time.Millisecond) {
		m.mu.Lock()
		if m.enabled && m.primary == p && m.standby == sb && !sb.IsClosed() && !sb.IsDraining() {
			m.stopReturnTimerLocked()
			m.retireToDrainingLocked(p, 5*time.Second)
			m.standby = nil
			m.primary = sb
			m.primary.SetActive(true)
			m.state = StateConnected
			m.signalPrimaryReadyLocked()
			m.mu.Unlock()

			m.notifyState("migrated to standby after route change")
			if m.cfg.OnFailover != nil {
				go m.cfg.OnFailover(p.PeerID, sb.PeerID, false)
			}
			m.reconcileAsync()
			return
		}
		m.mu.Unlock()
	}
	p.WakeHeartbeat()
	if sb != nil {
		sb.WakeHeartbeat()
	}
	m.reconcileAsync()
}

// DialTCP opens a 0-RTT TCP stream through the current Primary Exit peer (Fail-Closed if none).
func (m *Manager) DialTCP(ctx context.Context, dst proxy.TargetAddr) (*proxy.TrackedStream, error) {
	sess := m.getPrimary()
	if sess == nil {
		if err := m.waitForPrimary(ctx, 1500*time.Millisecond); err != nil {
			return nil, ErrTunnelDown
		}
		sess = m.getPrimary()
		if sess == nil {
			return nil, ErrTunnelDown
		}
	}
	st, err := sess.DialTCP(ctx, dst)
	if err == nil {
		return st, nil
	}
	// If Primary just transitioned to draining/closed while Standby was promoted, retry once on new Primary.
	if errors.Is(err, proxy.ErrPeerDraining) || errors.Is(err, proxy.ErrSessionClosed) {
		if next := m.getPrimary(); next != nil && next != sess {
			return next.DialTCP(ctx, dst)
		}
		if waitErr := m.waitForPrimary(ctx, 1500*time.Millisecond); waitErr == nil {
			if next := m.getPrimary(); next != nil && next != sess {
				return next.DialTCP(ctx, dst)
			}
		}
	}
	return nil, err
}

// SendUDP sends a UDP datagram via the current Primary Exit (automatically rebinds after failover!).
func (m *Manager) SendUDP(flowID uint32, dst proxy.TargetAddr, payload []byte) error {
	sess := m.getPrimary()
	if sess == nil {
		return ErrTunnelDown
	}
	err := sess.SendUDP(flowID, dst, payload)
	if err != nil && errors.Is(err, proxy.ErrSessionClosed) {
		if next := m.getPrimary(); next != nil && next != sess {
			return next.SendUDP(flowID, dst, payload)
		}
	}
	return err
}

// QueryDNS forwards a raw DNS wire query via Primary and replays transparently on failover (RFC-0001 §7.4).
func (m *Manager) QueryDNS(ctx context.Context, rawQuery []byte) ([]byte, error) {
	sess := m.getPrimary()
	if sess == nil {
		if err := m.waitForPrimary(ctx, 2*time.Second); err != nil {
			return nil, ErrTunnelDown
		}
		sess = m.getPrimary()
		if sess == nil {
			return nil, ErrTunnelDown
		}
	}
	resp, err := sess.QueryDNS(ctx, rawQuery)
	if err == nil {
		return resp, nil
	}
	// Transparent in-flight DNS replay on failover!
	if errors.Is(err, proxy.ErrSessionClosed) || errors.Is(err, proxy.ErrPeerDraining) {
		if waitErr := m.waitForPrimary(ctx, 2*time.Second); waitErr == nil {
			if next := m.getPrimary(); next != nil && next != sess {
				return next.QueryDNS(ctx, rawQuery)
			}
		}
	}
	return nil, err
}

func (m *Manager) getPrimary() *proxy.PeerSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.primary == nil || m.primary.IsClosed() {
		return nil
	}
	return m.primary
}

func (m *Manager) waitForPrimary(ctx context.Context, timeout time.Duration) error {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return ErrTunnelDown
	}
	if m.primary != nil && !m.primary.IsClosed() && !m.primary.IsDraining() {
		m.mu.Unlock()
		return nil
	}
	ch := m.standbyWait
	m.mu.Unlock()

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return ErrTunnelDown
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) signalPrimaryReadyLocked() {
	close(m.standbyWait)
	m.standbyWait = make(chan struct{})
}

// --- Internal Reconciliation & Failover Engine ---

func (m *Manager) reconcileAsync() {
	go m.reconcile()
}

func (m *Manager) reconcile() {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	needPrimary := m.primary == nil || m.primary.IsClosed() || m.primary.IsDraining()
	needStandby := m.standby == nil || m.standby.IsClosed() || m.standby.IsDraining()
	exclude := make(map[string]bool)
	if m.primary != nil && !m.primary.IsClosed() {
		exclude[m.primary.PeerID] = true
	}
	if m.standby != nil && !m.standby.IsClosed() {
		exclude[m.standby.PeerID] = true
	}
	for pid := range m.dialing {
		exclude[pid] = true
	}

	var primaryCand, standbyCand string
	if needPrimary {
		primaryCand = m.pickBestCandidateLocked(exclude)
		if primaryCand != "" {
			exclude[primaryCand] = true
			m.dialing[primaryCand] = true
		}
	}
	wantStandbyUpgrade := false
	if needStandby {
		standbyCand = m.pickBestCandidateLocked(exclude)
		if standbyCand != "" {
			exclude[standbyCand] = true
			m.dialing[standbyCand] = true
		}
	} else if m.standby != nil && len(m.dialing) == 0 {
		// Upgrade a distant hot standby when a significantly closer regional peer becomes available.
		if targetCC := m.targetCountryLocked(); targetCC != "" {
			curGeo := RegionProximityScore(targetCC, m.peerCountryLocked(m.standby.PeerID))
			if curGeo < GeoScoreSameCountry {
				wantStandbyUpgrade = true
				if cand := m.pickBestCandidateLocked(exclude); cand != "" {
					candGeo := RegionProximityScore(targetCC, m.peerCountryLocked(cand))
					if candGeo >= curGeo+GeoScoreStandbyUpgradeDelta {
						standbyCand = cand
						exclude[standbyCand] = true
						m.dialing[standbyCand] = true
					}
				}
			}
		}
	}
	if (needPrimary && primaryCand == "") || ((needStandby || wantStandbyUpgrade) && standbyCand == "") {
		m.scheduleCooldownRetryLocked(exclude)
	}
	m.mu.Unlock()

	if primaryCand != "" {
		go m.dialSlot(primaryCand, true)
	}
	if standbyCand != "" {
		go m.dialSlot(standbyCand, false)
	}
}

func (m *Manager) nextCooldownDurationLocked(peerID string) time.Duration {
	streak := m.failStreak[peerID]
	m.failStreak[peerID] = streak + 1
	base := 1500 * time.Millisecond
	d := base << min(streak, 3) // 1.5s -> 3s -> 6s -> 12s
	maxD := m.cfg.CooldownPeriod
	if maxD < 12*time.Second {
		if d > maxD {
			d = maxD
		}
	} else if d > 12*time.Second {
		d = 12 * time.Second
	}
	return d
}

func (m *Manager) scheduleCooldownRetryLocked(exclude map[string]bool) {
	now := time.Now()
	var earliest time.Time
	consider := func(pid string, p signal.PeerPresence) {
		if exclude[pid] || !p.ExitReady {
			return
		}
		if p.MaxClients > 0 && p.ActiveClients >= p.MaxClients {
			return
		}
		if until, ok := m.cooldown[pid]; ok && now.Before(until) {
			if earliest.IsZero() || until.Before(earliest) {
				earliest = until
			}
		}
	}
	for pid, p := range m.roster {
		if m.isTrustedExit(pid) {
			consider(pid, p)
		}
	}
	if m.allowPublic {
		for pid, p := range m.publicRoster {
			if p.PublicExit {
				if rec, exists := m.cfg.TrustStore.Get(pid); exists && rec.Revoked {
					continue
				}
				consider(pid, p)
			}
		}
	}
	if earliest.IsZero() {
		return
	}
	delay := time.Until(earliest) + 50*time.Millisecond
	if delay < 50*time.Millisecond {
		delay = 50 * time.Millisecond
	}
	if m.retryTimer != nil {
		m.retryTimer.Stop()
	}
	m.retryTimer = time.AfterFunc(delay, func() {
		m.reconcileAsync()
	})
}

func (m *Manager) dialAndPromote(peerID string) {
	m.mu.Lock()
	if !m.enabled || m.dialing[peerID] || !m.isPeerOnlineExitLocked(peerID) {
		m.mu.Unlock()
		return
	}
	m.dialing[peerID] = true
	m.mu.Unlock()
	m.dialSlot(peerID, true)
}

func (m *Manager) dialSlot(peerID string, wantPrimary bool) {
	defer func() {
		m.mu.Lock()
		delete(m.dialing, peerID)
		m.mu.Unlock()
	}()

	dialCtx, cancel := context.WithTimeout(m.parentCtx, 12*time.Second)
	defer cancel()

	var sessRef *proxy.PeerSession
	var refMu sync.Mutex

	sess, err := m.cfg.Dial(
		dialCtx,
		peerID,
		wantPrimary,
		func(graceMs uint16, reason byte) {
			refMu.Lock()
			s := sessRef
			refMu.Unlock()
			if s != nil {
				m.handleSessionDrain(s, graceMs, reason)
			}
		},
		func(reason string) {
			refMu.Lock()
			s := sessRef
			refMu.Unlock()
			if s != nil {
				m.handleSessionDead(s, reason)
			}
		},
		func(flowID uint32, from proxy.TargetAddr, payload []byte) {
			if m.cfg.OnDatagram != nil {
				m.cfg.OnDatagram(flowID, from, payload)
			}
		},
	)
	if err != nil {
		if m.cfg.OnTelemetry != nil {
			go m.cfg.OnTelemetry(peerID, 0, 0, 0, false, "punch_fail")
		}
		m.mu.Lock()
		cd := m.nextCooldownDurationLocked(peerID)
		m.cooldown[peerID] = time.Now().Add(cd)
		stillEnabled := m.enabled
		m.mu.Unlock()
		if stillEnabled {
			m.notifyState("dial retry: " + err.Error())
			// Immediately try another candidate (or schedule retryTimer when cooldown expires).
			m.reconcileAsync()
		}
		return
	}

	refMu.Lock()
	sessRef = sess
	refMu.Unlock()
	sess.SetOnStall(func() {
		m.handleSessionStall(sess)
	})

	m.mu.Lock()
	delete(m.cooldown, peerID)
	delete(m.failStreak, peerID)
	if !m.enabled {
		m.mu.Unlock()
		sess.Close("disabled during dial")
		return
	}

	var oldPrimary *proxy.PeerSession
	if wantPrimary || m.primary == nil || m.primary.IsClosed() || m.primary.IsDraining() {
		demotedToStandby := false
		if m.primary != nil && m.primary != sess {
			oldPrimary = m.primary
			// If a parallel Standby dial won the Primary slot moments earlier, demote it cleanly
			// into Hot Standby instead of draining & re-dialing the same peer from scratch.
			if m.standby == nil && !oldPrimary.IsClosed() && !oldPrimary.IsDraining() {
				m.standby = oldPrimary
				m.standby.SetActive(false)
				demotedToStandby = true
			} else {
				m.retireToDrainingLocked(oldPrimary, 10*time.Second)
			}
		}
		m.primary = sess
		m.primary.SetActive(true)
		if m.preferredCountry == "" {
			m.preferredCountry = m.peerCountryLocked(sess.PeerID)
		}
		m.state = StateConnected
		m.maybeScheduleCountryReturnLocked()
		m.signalPrimaryReadyLocked()
		m.mu.Unlock()

		m.notifyState("connected")
		if oldPrimary != nil && !demotedToStandby && m.cfg.OnFailover != nil {
			go m.cfg.OnFailover(oldPrimary.PeerID, sess.PeerID, false)
		}
		m.reconcileAsync()
		return
	}

	if m.standby == nil || m.standby.IsClosed() || m.standby.IsDraining() {
		m.standby = sess
		m.standby.SetActive(false)
		m.maybeScheduleCountryReturnLocked()
		m.mu.Unlock()
		m.notifyState("hot standby ready")
		return
	}

	// Replace a distant hot standby if this newly dialed candidate is regionally much closer.
	if targetCC := m.targetCountryLocked(); targetCC != "" {
		oldGeo := RegionProximityScore(targetCC, m.peerCountryLocked(m.standby.PeerID))
		newGeo := RegionProximityScore(targetCC, m.peerCountryLocked(sess.PeerID))
		if newGeo >= oldGeo+GeoScoreStandbyUpgradeDelta {
			oldStandby := m.standby
			m.standby = sess
			m.standby.SetActive(false)
			m.maybeScheduleCountryReturnLocked()
			m.mu.Unlock()
			m.recordClosedStats(oldStandby, "graceful_drain")
			oldStandby.Close("replaced by closer regional standby")
			m.notifyState("hot standby upgraded to closer region")
			return
		}
	}

	m.mu.Unlock()
	sess.Close("slot already filled")
}

func (m *Manager) stopReturnTimerLocked() {
	if m.returnTimer != nil {
		m.returnTimer.Stop()
		m.returnTimer = nil
	}
}

// maybeScheduleCountryReturnLocked schedules a graceful make-before-break return when we are
// temporarily on a fallback country/peer and a verified Standby in our priority country is ready.
// Requires CountryReturnHold (default 20s) of uninterrupted standby health to prevent flapping.
func (m *Manager) maybeScheduleCountryReturnLocked() {
	m.stopReturnTimerLocked()
	if !m.enabled || m.primary == nil || m.standby == nil || m.standby.IsClosed() || m.standby.IsDraining() {
		return
	}
	targetCC := m.targetCountryLocked()
	if targetCC == "" {
		return
	}
	primaryCC := m.peerCountryLocked(m.primary.PeerID)
	standbyCC := m.peerCountryLocked(m.standby.PeerID)
	// Only return when Primary is outside targetCountry and Standby is inside targetCountry
	// (or Standby is strictly closer by >= GeoScoreStandbyUpgradeDelta).
	primaryGeo := RegionProximityScore(targetCC, primaryCC)
	standbyGeo := RegionProximityScore(targetCC, standbyCC)
	wantsReturn := (primaryCC != targetCC && standbyCC == targetCC) ||
		(primaryGeo < GeoScoreSameCountry && standbyGeo >= primaryGeo+GeoScoreStandbyUpgradeDelta)
	if !wantsReturn {
		return
	}
	sb := m.standby
	hold := m.cfg.CountryReturnHold
	m.returnTimer = time.AfterFunc(hold, func() {
		m.tryGracefulCountryReturn(sb)
	})
}

func (m *Manager) tryGracefulCountryReturn(sb *proxy.PeerSession) {
	m.mu.Lock()
	if !m.enabled || m.standby != sb || m.primary == nil || sb.IsClosed() || sb.IsDraining() {
		m.mu.Unlock()
		return
	}
	curPrimary := m.primary
	m.mu.Unlock()

	// Confirm Standby is healthy right now before performing graceful swap.
	if !sb.ProbeAlive(500 * time.Millisecond) {
		sb.WakeHeartbeat()
		return
	}

	m.mu.Lock()
	if !m.enabled || m.standby != sb || m.primary != curPrimary || sb.IsClosed() || sb.IsDraining() {
		m.mu.Unlock()
		return
	}
	m.stopReturnTimerLocked()
	m.retireToDrainingLocked(curPrimary, 10*time.Second)
	m.standby = nil
	m.primary = sb
	m.primary.SetActive(true)
	m.state = StateConnected
	m.signalPrimaryReadyLocked()
	m.mu.Unlock()

	m.notifyState("graceful return to preferred country")
	if m.cfg.OnFailover != nil {
		go m.cfg.OnFailover(curPrimary.PeerID, sb.PeerID, false)
	}
	m.reconcileAsync()
}

// handleSessionDrain implements RFC-0001 §7.2 Graceful Handover (0 dropped TCP streams!).
func (m *Manager) handleSessionDrain(sess *proxy.PeerSession, graceMs uint16, _ byte) {
	grace := time.Duration(graceMs) * time.Millisecond
	if grace <= 0 || grace > 15*time.Second {
		grace = 10 * time.Second
	}

	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}

	if m.standby == sess {
		m.stopReturnTimerLocked()
		m.standby = nil
		m.mu.Unlock()
		m.recordClosedStats(sess, "graceful_drain")
		sess.Close("standby draining")
		m.notifyState("standby draining")
		m.reconcileAsync()
		return
	}

	if m.primary != sess {
		m.mu.Unlock()
		return
	}

	// Move old Primary to draining list for grace period so active TCP streams finish cleanly!
	m.retireToDrainingLocked(sess, grace)
	if m.standby != nil && !m.standby.IsClosed() && !m.standby.IsDraining() {
		promoted := m.standby
		m.stopReturnTimerLocked()
		m.standby = nil
		m.primary = promoted
		m.primary.SetActive(true)
		m.state = StateConnected
		m.signalPrimaryReadyLocked()
		m.mu.Unlock()

		m.notifyState("graceful failover to hot standby")
		if m.cfg.OnFailover != nil {
			go m.cfg.OnFailover(sess.PeerID, promoted.PeerID, false)
		}
		m.reconcileAsync()
		return
	}

	// No standby available yet -> Fail-Closed DEGRADED for new streams while draining old ones.
	m.primary = nil
	m.state = StateDegraded
	m.mu.Unlock()
	m.notifyState("primary draining, reconnecting")
	m.reconcileAsync()
}

// handleSessionStall implements Phase-1 Make-Before-Break Soft Handover:
// Triggered after ~1.0-1.5s of Primary silence before hard reset.
// - If Standby is verified alive, promotes Standby in < 50ms while keeping old Primary draining
//   for 10s (so in-flight TCP streams survive micro-blinks; if truly dead, Phase-2 DPD resets them).
// - If Standby ALSO fails probe (local leecher radio blink), keeps Primary alive up to Phase-2 DPD
//   so local 2s blinks survive with 0 dropped TCP streams, while waking Standby's DPD.
func (m *Manager) handleSessionStall(sess *proxy.PeerSession) {
	m.mu.Lock()
	if !m.enabled || m.primary != sess || sess.IsClosed() || sess.IsDraining() {
		m.mu.Unlock()
		return
	}
	sb := m.standby
	m.mu.Unlock()

	if sb == nil || sb.IsClosed() || sb.IsDraining() {
		m.reconcileAsync()
		return
	}

	// Always actively probe Standby (takes ~1 RTT when healthy): confirms both that Standby
	// is not a zombie AND that our own local radio is still online (not a leecher blackout).
	if !sb.ProbeAlive(450 * time.Millisecond) {
		// Both Primary and Standby stopped responding -> likely local leecher blink or zombie standby.
		// Keep Primary alive until Phase-2 hard timeout; wake Standby DPD so true zombies get evicted fast.
		sb.WakeHeartbeat()
		return
	}

	m.mu.Lock()
	if !m.enabled || m.primary != sess || m.standby != sb || sb.IsClosed() || sb.IsDraining() {
		m.mu.Unlock()
		return
	}
	// If Primary recovered while we were probing Standby, do not flap!
	if sess.RecentlyAlive(800 * time.Millisecond) {
		m.mu.Unlock()
		return
	}
	// Promote verified Standby immediately; retire stalled Primary to draining grace without hard reset!
	m.retireToDrainingLocked(sess, 10*time.Second)
	// Short anti-flap cooldown so we don't immediately re-dial the stalled peer while it drains.
	if until, ok := m.cooldown[sess.PeerID]; !ok || until.Before(time.Now().Add(3*time.Second)) {
		m.cooldown[sess.PeerID] = time.Now().Add(3 * time.Second)
	}
	m.stopReturnTimerLocked()
	m.standby = nil
	m.primary = sb
	m.primary.SetActive(true)
	m.state = StateConnected
	m.signalPrimaryReadyLocked()
	m.mu.Unlock()

	m.notifyState("soft handover to verified standby")
	if m.cfg.OnFailover != nil {
		go m.cfg.OnFailover(sess.PeerID, sb.PeerID, false)
	}
	m.reconcileAsync()
}

// handleSessionDead implements RFC-0001 §7.2 Hard Failover (immediate RST + < 50 ms Standby swap).
func (m *Manager) handleSessionDead(sess *proxy.PeerSession, reason string) {
	// Immediate local TCP RST so apps don't hang for 60s!
	sess.ResetAllStreams()

	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	m.cooldown[sess.PeerID] = time.Now().Add(m.nextCooldownDurationLocked(sess.PeerID))

	if m.standby == sess {
		m.stopReturnTimerLocked()
		m.standby = nil
		m.mu.Unlock()
		m.recordClosedStats(sess, "hard_drop")
		sess.Close(reason)
		m.notifyState("standby lost")
		m.reconcileAsync()
		return
	}

	if m.primary != sess {
		if t, ok := m.draining[sess]; ok {
			t.Stop()
			delete(m.draining, sess)
			m.mu.Unlock()
			m.recordClosedStats(sess, "graceful_drain")
			return
		}
		m.mu.Unlock()
		return
	}

	m.recordClosedStats(sess, "hard_drop")
	if m.standby != nil && !m.standby.IsClosed() && !m.standby.IsDraining() {
		promoted := m.standby
		m.stopReturnTimerLocked()
		m.standby = nil
		m.primary = promoted
		m.primary.SetActive(true)
		m.state = StateConnected
		m.signalPrimaryReadyLocked()
		m.mu.Unlock()

		m.notifyState("hard failover to hot standby")
		if m.cfg.OnFailover != nil {
			go m.cfg.OnFailover(sess.PeerID, promoted.PeerID, true)
		}
		m.reconcileAsync()
		return
	}

	// Fail-Closed kill switch: tun0 stays UP, drops traffic until new Primary connects.
	m.primary = nil
	m.state = StateDegraded
	m.mu.Unlock()
	m.notifyState("primary lost (fail-closed): " + reason)
	m.reconcileAsync()
}

func (m *Manager) retireToDrainingLocked(sess *proxy.PeerSession, grace time.Duration) {
	if _, exists := m.draining[sess]; exists {
		return
	}
	timer := time.AfterFunc(grace, func() {
		m.mu.Lock()
		delete(m.draining, sess)
		m.mu.Unlock()
		m.recordClosedStats(sess, "graceful_drain")
		sess.Close("drain grace elapsed")
	})
	m.draining[sess] = timer
}

func (m *Manager) recordClosedStats(sess *proxy.PeerSession, disconnectKind string) {
	rx := sess.RXBytes()
	tx := sess.TXBytes()
	m.baseRX.Add(rx)
	m.baseTX.Add(tx)
	if m.cfg.OnTelemetry != nil {
		go m.cfg.OnTelemetry(sess.PeerID, uint64(max(0, rx)), uint64(max(0, tx)), sess.RTTMS(), true, disconnectKind)
	}
}

func (m *Manager) pickBestCandidateLocked(exclude map[string]bool) string {
	now := time.Now()
	targetCountry := m.targetCountryLocked()
	type scored struct {
		peerID string
		score  int
	}
	var list []scored
	seen := make(map[string]bool)

	scorePeer := func(pid string, p signal.PeerPresence, isTrusted bool) {
		if seen[pid] || exclude[pid] || !p.ExitReady {
			return
		}
		if until, ok := m.cooldown[pid]; ok && now.Before(until) {
			return
		}
		if p.MaxClients > 0 && p.ActiveClients >= p.MaxClients {
			return
		}
		seen[pid] = true
		sc := (100 - p.LoadPct) / 2
		if isTrusted {
			sc += 35 // Prefer Trusted Circle over Public within the same region
		}
		if pid == m.preferredPeerID {
			sc += 500
		}
		if targetCountry != "" {
			sc += RegionProximityScore(targetCountry, p.ObservedCountry)
		}
		if p.Charging {
			sc += 10
		}
		if p.HasIPv6 {
			sc += 8
		}
		if p.NetKind == "wifi" || p.NetKind == "ethernet" {
			sc += 12
		}
		switch p.NATType {
		case "ipv6_direct", "open":
			sc += 15
		case "eim_cone":
			sc += 10
		case "edm_seq":
			sc += 3
		case "edm_rand", "unknown":
			sc -= 15
		}
		list = append(list, scored{peerID: pid, score: sc})
	}

	for pid, p := range m.roster {
		if m.isTrustedExit(pid) {
			scorePeer(pid, p, true)
		}
	}
	// RFC-0001 INV-6: Only consider Public Exit nodes when trust scope explicitly permits it!
	if m.allowPublic {
		for pid, p := range m.publicRoster {
			if p.PublicExit {
				if rec, exists := m.cfg.TrustStore.Get(pid); exists && rec.Revoked {
					continue
				}
				scorePeer(pid, p, false)
			}
		}
	}
	if len(list) == 0 {
		return ""
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		return list[i].peerID < list[j].peerID
	})
	return list[0].peerID
}

func (m *Manager) notifyState(detail string) {
	if m.cfg.OnState == nil {
		return
	}
	state, pID, sID, rtt, _, _ := m.StateSnapshot()
	go m.cfg.OnState(state, pID, sID, rtt, detail)
}
