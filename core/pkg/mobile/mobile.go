// Package mobile exposes a thin gomobile-bindable FFI facade over the Telepat Go Core
// for Android (.aar) integration.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/node"
	"telepat/core/pkg/proxy"
	"telepat/core/pkg/signal"
)

// CoreCallbacks is implemented by Android (Kotlin) to receive async events from the Go Core.
type CoreCallbacks interface {
	OnCoordinatorState(connected bool, country string, errMsg string)
	OnPeerOnline(peerJSON string)
	OnPeerOffline(peerID string, reason string)
	OnPublicRoster(peersJSON string)
	OnPublicPeerOnline(peerJSON string)
	OnPublicPeerOffline(peerID string, reason string)
	OnPeerStats(statsJSON string)
	OnTunnelState(state string, primaryPeerID string, standbyPeerID string, rttMS int, detail string)
	OnTrafficUpdate(vpnRxBytes int64, vpnTxBytes int64, seededRxBytes int64, seededTxBytes int64, activeClients int)
	OnConnectedClients(clientsJSON string)
	OnThanksReceived(totalThanks int64, delta int64, fromName string, fromCountry string, ts int64)
	OnFriendAdded(peerJSON string, usedToken string)
	OnFriendPaired(peerID string)
}

// TelepatCore wraps node.Node with gomobile-compatible signatures.
type TelepatCore struct {
	mu      sync.Mutex
	n       *node.Node
	cb      CoreCallbacks
	cancel  context.CancelFunc
	started bool
}

// NewCore initializes the Dual-Mode Telepat Go Core using persisted Ed25519 + X25519 private keys.
func NewCore(ikPrivB64, ekPrivB64 string, ekValidUntil int64, cb CoreCallbacks) (*TelepatCore, error) {
	ikPriv, err := tpcrypto.DecodeB64Var(ikPrivB64)
	if err != nil {
		return nil, err
	}
	ekPriv, err := tpcrypto.DecodeB64Exact(ekPrivB64, 32)
	if err != nil {
		return nil, err
	}
	id, err := tpcrypto.IdentityFromRaw(ikPriv, ekPriv, ekValidUntil)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	core := &TelepatCore{
		cb:     cb,
		cancel: cancel,
	}

	n, err := node.New(ctx, node.Config{
		Identity:       id,
		TrustStore:     tpcrypto.NewTrustStore(),
		ListenUDPPort:  0,
		LocalDNSServer: "1.1.1.1:53",
		MaxRateMbps:    15,
		DailyLimitMB:   0,
		MaxClients:     3,
		OnCoordinatorState: func(connected bool, country string, err error) {
			if cb != nil {
				msg := ""
				if err != nil {
					msg = err.Error()
				}
				cb.OnCoordinatorState(connected, country, msg)
			}
		},
		OnPeerOnline: func(p signal.PeerPresence) {
			if cb != nil {
				cb.OnPeerOnline(marshalPresenceJSON(p))
			}
		},
		OnPeerOffline: func(peerID, reason string) {
			if cb != nil {
				cb.OnPeerOffline(peerID, reason)
			}
		},
		OnPublicRoster: func(peers []signal.PeerPresence) {
			if cb != nil {
				items := make([]map[string]any, 0, len(peers))
				for _, p := range peers {
					items = append(items, presenceMap(p))
				}
				b, _ := json.Marshal(items)
				cb.OnPublicRoster(string(b))
			}
		},
		OnPublicPeerOnline: func(p signal.PeerPresence) {
			if cb != nil {
				cb.OnPublicPeerOnline(marshalPresenceJSON(p))
			}
		},
		OnPublicPeerOffline: func(peerID, reason string) {
			if cb != nil {
				cb.OnPublicPeerOffline(peerID, reason)
			}
		},
		OnPeerStats: func(rawJSON string) {
			if cb != nil {
				cb.OnPeerStats(rawJSON)
			}
		},
		OnTunnelState: func(state, primaryID, standbyID string, rttMS int, detail string) {
			if cb != nil {
				cb.OnTunnelState(state, primaryID, standbyID, rttMS, detail)
			}
		},
		OnConnectedClients: func(clients []proxy.ConnectedClient) {
			if cb != nil {
				b, _ := json.Marshal(clients)
				cb.OnConnectedClients(string(b))
			}
		},
		OnThanksDetail: func(totalThanks, delta uint64, fromName, fromCountry string, ts int64) {
			if cb != nil {
				cb.OnThanksReceived(int64(totalThanks), int64(delta), fromName, fromCountry, ts)
			}
		},
		OnFriendAdded: func(peer tpcrypto.TrustedPeer, usedToken string) {
			if cb != nil {
				b, _ := json.Marshal(peer)
				cb.OnFriendAdded(string(b), usedToken)
			}
		},
		OnFriendPaired: func(peerID string) {
			if cb != nil {
				cb.OnFriendPaired(peerID)
			}
		},
	})
	if err != nil {
		cancel()
		return nil, err
	}
	core.n = n
	go core.trafficTickerLoop(ctx)
	return core, nil
}

// Start connects to the Coordinator WSS endpoint.
func (c *TelepatCore) Start(coordWSURL, inviteToken string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		return errors.New("core closed")
	}
	if c.started {
		return nil
	}
	c.started = true
	return c.n.StartCoordinator(coordWSURL, inviteToken)
}

// Stop shuts down the entire Go Core (TUN, QUIC, Exit, Coordinator).
func (c *TelepatCore) Stop() {
	c.mu.Lock()
	n := c.n
	c.n = nil
	c.started = false
	cancel := c.cancel
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if n != nil {
		_ = n.Close()
	}
}

// UpsertTrustedPeer adds or updates a friend in the local Zero-Trust Trust Store (JSON format).
func (c *TelepatCore) UpsertTrustedPeer(peerJSON string) error {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return errors.New("core closed")
	}
	var p tpcrypto.TrustedPeer
	if err := json.Unmarshal([]byte(peerJSON), &p); err != nil {
		return err
	}
	return n.UpsertTrustedPeer(p)
}

// RevokePeer revokes a trusted peer locally.
func (c *TelepatCore) RevokePeer(peerID string) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.RevokePeer(peerID)
	}
}

// BlockRevokedPeer registers a persisted revoked peer ID in the local denylist
// so it remains blocked even across restarts when Open Sharing is enabled.
func (c *TelepatCore) BlockRevokedPeer(peerID string) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.BlockRevokedPeer(peerID)
	}
}

// SetLocalSubnets updates the Exit Anti-SSRF blocklist with comma-separated CIDR prefixes
// from Android LinkProperties (blocking IPv6 /64 LAN and local IPv4 subnets on Android 11+).
func (c *TelepatCore) SetLocalSubnets(cidrsCSV string) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return
	}
	var cidrs []string
	for _, part := range strings.Split(cidrsCSV, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			cidrs = append(cidrs, trimmed)
		}
	}
	n.SetLocalSubnets(cidrs)
}

// SetDailyUsedBytes seeds the Exit daily quota counter with bytes already shared today
// so restarting the app does not reset the sharer's daily volume cap.
func (c *TelepatCore) SetDailyUsedBytes(usedBytes int64) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.SetDailyUsedBytes(usedBytes)
	}
}

// RegisterFriendInvite registers a local one-time friend invite token for automatic mutual pairing.
func (c *TelepatCore) RegisterFriendInvite(token string, expiresAtSec int64) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.RegisterFriendInvite(token, expiresAtSec)
	}
}

// SendFriendAccept sends an E2E mutual pairing acceptance for a peer whose invite link was imported.
func (c *TelepatCore) SendFriendAccept(targetPeerID, token string) error {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return errors.New("core closed")
	}
	return n.SendFriendAccept(targetPeerID, token)
}

// EnableClientVpn attaches Android's VpnService ParcelFileDescriptor (detached fd) to gVisor netstack
// and enables the Seamless Failover Client VPN tunnel toward targetPeerID / countryHint.
// Refuses to start (and closes tunFd) if targetPeerID is offline / not exit-ready.
func (c *TelepatCore) EnableClientVpn(tunFd int, targetPeerID, countryHint string) error {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		if tunFd >= 0 {
			_ = syscall.Close(tunFd)
		}
		return errors.New("core closed")
	}
	if !n.CanConnectPeer(targetPeerID) {
		if tunFd >= 0 {
			_ = syscall.Close(tunFd)
		}
		return errors.New("target peer is offline")
	}
	if tunFd >= 0 {
		// MUST be non-blocking so Go registers tunFd with epoll netpoller;
		// otherwise Close() on Linux/Android cannot interrupt a blocked read() syscall!
		_ = syscall.SetNonblock(tunFd, true)
		tunFile := os.NewFile(uintptr(tunFd), "telepat-tun")
		if tunFile == nil {
			return errors.New("invalid tun file descriptor")
		}
		if err := n.AttachTUN(tunFile, true); err != nil {
			_ = tunFile.Close()
			return err
		}
	}
	n.EnableClient(targetPeerID, countryHint)
	return nil
}

// SwitchPeer switches the active VPN Exit peer seamlessly (reusing Hot Standby if matched).
// Returns false without dialing if targetPeerID is offline or not sharing.
func (c *TelepatCore) SwitchPeer(targetPeerID, countryHint string) bool {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return false
	}
	return n.SwitchPeer(targetPeerID, countryHint)
}

// DisableClientVpn detaches TUN and closes all client QUIC sessions (Seeding remains unaffected!).
func (c *TelepatCore) DisableClientVpn() {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.DisableClient()
		n.DetachTUN()
	}
}

// SetExitPolicy enables or gracefully disables Seeding with speed/quota limits and 10s DRAIN.
func (c *TelepatCore) SetExitPolicy(enabled bool, maxRateMbps int, dailyLimitMB int64, maxClients int, drainReason int) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.SetExitPolicy(enabled, maxRateMbps, dailyLimitMB, maxClients, byte(drainReason))
	}
}

// SetPublicExit enables or disables Open Sharing (advertising exit node on the public map).
func (c *TelepatCore) SetPublicExit(enabled bool) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.SetPublicExit(enabled)
	}
}

// SetDisplayName updates the profile name signed into PresenceDescriptor (visible on public map).
func (c *TelepatCore) SetDisplayName(name string) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.SetDisplayName(name)
	}
}

// UpdateNetwork notifies Go Core of Android active network kind ("wifi"|"cellular") and DNS server.
func (c *TelepatCore) UpdateNetwork(netKind, dnsServer string) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.UpdateNetwork(netKind, dnsServer)
	}
}

// SetForeignVpn tells Go Core whether outbound traffic currently traverses a third-party VPN
// so local physical-interface candidates are omitted from P2P hole punching.
func (c *TelepatCore) SetForeignVpn(active bool) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.SetForeignVPN(active)
	}
}

// NotifyRouteChanged triggers an immediate UDP socket rebind, Coordinator reconnect, and STUN re-probe
// when the system's outbound route changes (e.g., a third-party VPN starts, reconnects, or stops).
func (c *TelepatCore) NotifyRouteChanged() {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.NotifyRouteChanged()
	}
}

// UpdateBattery notifies Go Core of battery percentage and charging state.
func (c *TelepatCore) UpdateBattery(pct int, charging bool) {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		n.UpdateBattery(pct, charging)
	}
}

// SendThanks sends a signed anonymous thank-you to targetPeerID via Coordinator.
func (c *TelepatCore) SendThanks(targetPeerID string) error {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return errors.New("core closed")
	}
	return n.SendThanks(targetPeerID)
}

// RequestPeerStats requests fresh quality indices & 12-bar histograms for all trusted peers.
func (c *TelepatCore) RequestPeerStats() {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n != nil {
		_ = n.RequestPeerStats()
	}
}

// GetSnapshotJSON returns a JSON snapshot of the Go Core state and traffic counters.
func (c *TelepatCore) GetSnapshotJSON() string {
	c.mu.Lock()
	n := c.n
	c.mu.Unlock()
	if n == nil {
		return "{}"
	}
	b, _ := json.Marshal(n.Snapshot())
	return string(b)
}

func presenceMap(p signal.PeerPresence) map[string]any {
	return map[string]any{
		"peer_id":          p.PeerID,
		"display_name":     p.DisplayName,
		"observed_country": p.ObservedCountry,
		"exit_ready":       p.ExitReady,
		"public_exit":      p.PublicExit,
		"is_public":        p.IsPublic,
		"nat_type":         p.NATType,
		"net_kind":         p.NetKind,
		"has_ipv6":         p.HasIPv6,
		"charging":         p.Charging,
		"load_pct":         p.LoadPct,
		"active_clients":   p.ActiveClients,
		"max_clients":      p.MaxClients,
	}
}

func marshalPresenceJSON(p signal.PeerPresence) string {
	b, _ := json.Marshal(presenceMap(p))
	return string(b)
}

func (c *TelepatCore) trafficTickerLoop(ctx context.Context) {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	var lastRX, lastTX, lastSeedRX, lastSeedTX int64
	var lastClients int
	var hadSpeed bool
	var lastClientsJSON string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			n := c.n
			cb := c.cb
			c.mu.Unlock()
			if n == nil || cb == nil {
				continue
			}
			snap := n.Snapshot()
			bytesChanged := snap.VpnRXBytes != lastRX || snap.VpnTXBytes != lastTX ||
				snap.SeededRXBytes != lastSeedRX || snap.SeededTXBytes != lastSeedTX
			if bytesChanged || snap.ActiveClients != lastClients || hadSpeed {
				lastRX = snap.VpnRXBytes
				lastTX = snap.VpnTXBytes
				lastSeedRX = snap.SeededRXBytes
				lastSeedTX = snap.SeededTXBytes
				lastClients = snap.ActiveClients
				hadSpeed = bytesChanged
				cb.OnTrafficUpdate(snap.VpnRXBytes, snap.VpnTXBytes, snap.SeededRXBytes, snap.SeededTXBytes, snap.ActiveClients)
			}
			if b, err := json.Marshal(snap.Clients); err == nil {
				curJSON := string(b)
				if curJSON != lastClientsJSON {
					lastClientsJSON = curJSON
					cb.OnConnectedClients(curJSON)
				}
			}
		}
	}
}
