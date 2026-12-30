package punch

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/udpmux"
)

// Candidate represents a network endpoint exchanged inside E2E-encrypted signal_sealed.
type Candidate struct {
	Addr       string `json:"addr"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Scope      string `json:"scope"` // "lan" | "ipv6" | "upnp" | "srflx"
	Priority   int    `json:"priority"`
	PortStride int    `json:"port_stride"`
}

const (
	PunchBurstCount     = 16
	PunchFastBurstCount = 4
	PunchFastInterval   = 40 * time.Millisecond
	PunchInterval       = 150 * time.Millisecond
	PunchTimeout        = 3500 * time.Millisecond
	ExitAckTail         = 1500 * time.Millisecond
)

// CandidateFilter decides whether a remote candidate IP and port are permitted for UDP hole punching.
type CandidateFilter func(addr netip.Addr, port uint16) bool

type activeSession struct {
	sessionID [8]byte
	punchKey  []byte
	filter    CandidateFilter
	winCh     chan *net.UDPAddr
	stopSend  chan struct{}
	stopOnce  sync.Once
	winOnce   sync.Once
}

func (s *activeSession) signalStopSend() {
	s.stopOnce.Do(func() { close(s.stopSend) })
}

// Puncher executes RFC-0001 §5.2–5.3 HMAC-authenticated UDP Hole Punching on a shared udpmux.Mux.
type Puncher struct {
	mux *udpmux.Mux

	mu       sync.RWMutex
	sessions map[[8]byte]*activeSession
}

func New(mux *udpmux.Mux) *Puncher {
	p := &Puncher{
		mux:      mux,
		sessions: make(map[[8]byte]*activeSession),
	}
	mux.SetPunchHandler(p.onControlPacket)
	return p
}

// GatherLocalCandidates collects STUN, LAN, and global IPv6 unicast candidates bound to localPort.
func GatherLocalCandidates(localPort int, stunRes udpmux.NATResult) []Candidate {
	return GatherLocalCandidatesWithOptions(localPort, stunRes, true)
}

// GatherLocalCandidatesWithOptions collects STUN candidates and, when includeLocalInterfaces is true,
// local LAN/IPv6 interface addresses (without loopback). Set includeLocalInterfaces=false when operating
// over a third-party VPN or responding to untrusted public clients so LAN/local interfaces are never leaked.
func GatherLocalCandidatesWithOptions(localPort int, stunRes udpmux.NATResult, includeLocalInterfaces bool) []Candidate {
	return GatherLocalCandidatesWithPolicy(localPort, stunRes, includeLocalInterfaces, false)
}

// GatherLocalCandidatesWithPolicy collects STUN candidates and, according to policy, local interface
// and/or loopback addresses. allowLoopback MUST remain false in production.
func GatherLocalCandidatesWithPolicy(localPort int, stunRes udpmux.NATResult, includeLocalInterfaces, allowLoopback bool) []Candidate {
	var out []Candidate
	seen := make(map[string]struct{})
	add := func(c Candidate) {
		key := fmtAddr(c.Addr, c.Port)
		if _, dup := seen[key]; dup || c.Port <= 0 {
			return
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}

	if stunRes.Endpoint.IsValid() {
		scope := "srflx"
		prio := 60
		if stunRes.Endpoint.Addr().Is6() {
			scope = "ipv6"
			prio = 95
		}
		add(Candidate{
			Addr:       stunRes.Endpoint.Addr().String(),
			Port:       int(stunRes.Endpoint.Port()),
			Proto:      "udp",
			Scope:      scope,
			Priority:   prio,
			PortStride: stunRes.PortStride,
		})
	}

	if includeLocalInterfaces {
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ap, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				ap = ap.Unmap()
				if ap.IsLinkLocalUnicast() || ap.IsMulticast() || ap.IsUnspecified() {
					continue
				}
				if ap.IsLoopback() {
					if allowLoopback {
						add(Candidate{Addr: ap.String(), Port: localPort, Proto: "udp", Scope: "lan", Priority: 40})
					}
				} else if ap.Is6() && !ap.IsPrivate() {
					add(Candidate{Addr: ap.String(), Port: localPort, Proto: "udp", Scope: "ipv6", Priority: 90})
				} else if ap.Is4() && ap.IsPrivate() {
					add(Candidate{Addr: ap.String(), Port: localPort, Proto: "udp", Scope: "lan", Priority: 100})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Priority > out[j].Priority })
	return out
}

// Punch runs synchronized UDP hole punching toward remoteCandidates and returns the first
// verified remote *net.UDPAddr that answered with a valid HMAC PUNCH_ACK (or sent a valid PUNCH_PROBE).
func (p *Puncher) Punch(
	ctx context.Context,
	sessionID [8]byte,
	punchKey []byte,
	remoteCandidates []Candidate,
	startDelay time.Duration,
) (*net.UDPAddr, error) {
	return p.PunchWithRole(ctx, sessionID, punchKey, remoteCandidates, startDelay, false)
}

// PunchWithRole runs synchronized UDP hole punching. When isExit is true, the session keeps
// answering incoming PUNCH_PROBE packets for a short tail window after the first contact so
// the client reliably receives PUNCH_ACK even across lossy mobile CGNAT paths.
func (p *Puncher) PunchWithRole(
	ctx context.Context,
	sessionID [8]byte,
	punchKey []byte,
	remoteCandidates []Candidate,
	startDelay time.Duration,
	isExit bool,
) (*net.UDPAddr, error) {
	return p.PunchWithPolicy(ctx, sessionID, punchKey, remoteCandidates, startDelay, isExit, nil)
}

// PunchWithPolicy runs synchronized UDP hole punching while enforcing filter (when non-nil)
// on every outbound candidate target and inbound peer-reflexive source address.
func (p *Puncher) PunchWithPolicy(
	ctx context.Context,
	sessionID [8]byte,
	punchKey []byte,
	remoteCandidates []Candidate,
	startDelay time.Duration,
	isExit bool,
	filter CandidateFilter,
) (*net.UDPAddr, error) {
	if len(remoteCandidates) == 0 {
		return nil, errors.New("no remote candidates")
	}

	sess := &activeSession{
		sessionID: sessionID,
		punchKey:  append([]byte(nil), punchKey...),
		filter:    filter,
		winCh:     make(chan *net.UDPAddr, 1),
		stopSend:  make(chan struct{}),
	}

	p.mu.Lock()
	p.sessions[sessionID] = sess
	p.mu.Unlock()
	defer func() {
		sess.signalStopSend()
		p.mu.Lock()
		delete(p.sessions, sessionID)
		p.mu.Unlock()
	}()

	if startDelay > 0 && startDelay <= 500*time.Millisecond {
		select {
		case <-time.After(startDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	targets := expandTargets(remoteCandidates, filter)
	if len(targets) == 0 {
		return nil, errors.New("no resolvable remote candidates")
	}

	punchCtx, cancel := context.WithTimeout(ctx, PunchTimeout)
	defer cancel()

	// Send synchronized burst of HMAC-authenticated PUNCH_PROBE packets.
	// Uses a dedicated stopSend channel (NEVER reads sess.winCh) so the winning address
	// can never be stolen from PunchWithRole's select below.
	go func() {
		for seq := uint16(1); seq <= PunchBurstCount; seq++ {
			pkt := BuildPunchPacket(udpmux.TypePunchProbe, sessionID, seq, punchKey)
			for _, dst := range targets {
				_ = p.mux.WriteControl(pkt, dst)
			}
			wait := PunchInterval
			if seq <= PunchFastBurstCount {
				wait = PunchFastInterval
			}
			select {
			case <-time.After(wait):
			case <-punchCtx.Done():
				return
			case <-sess.stopSend:
				return
			}
		}
	}()

	select {
	case winner := <-sess.winCh:
		sess.signalStopSend()
		if isExit {
			// Keep session registered briefly so late/retried PUNCH_PROBEs from the client
			// still get PUNCH_ACK replies while QUIC Initial is in flight.
			tailTimer := time.NewTimer(ExitAckTail)
			defer tailTimer.Stop()
			select {
			case <-tailTimer.C:
			case <-ctx.Done():
			}
		}
		return winner, nil
	case <-punchCtx.Done():
		return nil, errors.New("udp hole punching timed out (UNREACHABLE_NAT)")
	}
}

func (p *Puncher) onControlPacket(pktType byte, pkt []byte, from *net.UDPAddr) {
	if len(pkt) != udpmux.PunchPktLen {
		return
	}
	var sid [8]byte
	copy(sid[:], pkt[3:11])

	p.mu.RLock()
	sess := p.sessions[sid]
	p.mu.RUnlock()
	if sess == nil {
		return
	}

	// Verify 128-bit HMAC-SHA256 before trusting source address (Zero-Trust).
	expected := tpcrypto.PunchHMAC128(sess.punchKey, pkt[:13])
	if !hmac.Equal(expected[:], pkt[13:29]) {
		return
	}

	// Normalize IPv4-mapped IPv6 addresses from dual-stack UDP sockets.
	peerAddr := &net.UDPAddr{IP: append(net.IP(nil), from.IP...), Port: from.Port, Zone: from.Zone}
	if ip4 := peerAddr.IP.To4(); ip4 != nil {
		peerAddr.IP = ip4
	}
	if sess.filter != nil {
		ap, ok := netip.AddrFromSlice(peerAddr.IP)
		if !ok || peerAddr.Port < 1 || peerAddr.Port > 65535 || !sess.filter(ap.Unmap(), uint16(peerAddr.Port)) {
			return
		}
	}

	seq := binary.BigEndian.Uint16(pkt[11:13])
	if pktType == udpmux.TypePunchProbe {
		// Peer-reflexive learning: answer directly to observed src IP:port AND, for primary probes
		// (bit 15 == 0), send a single reflexive PUNCH_PROBE (bit 15 == 1) so the remote side
		// replies with PUNCH_ACK to confirm 2-way reachability without ping-pong amplification.
		// Do NOT declare victory on a unidirectional PUNCH_PROBE: asymmetric routes (e.g., LAN/IPv6
		// while a third-party VPN captures outbound traffic) deliver probes 1-way but drop replies.
		ack := BuildPunchPacket(udpmux.TypePunchAck, sid, seq, sess.punchKey)
		_ = p.mux.WriteControl(ack, peerAddr)
		var probe []byte
		if seq&0x8000 == 0 {
			probe = BuildPunchPacket(udpmux.TypePunchProbe, sid, seq|0x8000, sess.punchKey)
			_ = p.mux.WriteControl(probe, peerAddr)
		}
		time.AfterFunc(40*time.Millisecond, func() {
			_ = p.mux.WriteControl(ack, peerAddr)
			if probe != nil {
				select {
				case <-sess.stopSend:
				default:
					_ = p.mux.WriteControl(probe, peerAddr)
				}
			}
		})
		return
	}

	// Only a valid HMAC PUNCH_ACK proves true bidirectional reachability on peerAddr.
	sess.winOnce.Do(func() {
		select {
		case sess.winCh <- peerAddr:
		default:
		}
	})
}

// BuildPunchPacket encodes a 29-byte RFC-0001 §5.1–5.2 PUNCH_PROBE or PUNCH_ACK frame.
func BuildPunchPacket(pktType byte, sessionID [8]byte, seq uint16, punchKey []byte) []byte {
	pkt := make([]byte, udpmux.PunchPktLen)
	pkt[0] = udpmux.Magic0
	pkt[1] = udpmux.Magic1
	pkt[2] = pktType
	copy(pkt[3:11], sessionID[:])
	binary.BigEndian.PutUint16(pkt[11:13], seq)
	mac := tpcrypto.PunchHMAC128(punchKey, pkt[:13])
	copy(pkt[13:29], mac[:])
	return pkt
}

func expandTargets(cands []Candidate, filter CandidateFilter) []*net.UDPAddr {
	sorted := append([]Candidate(nil), cands...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Priority > sorted[j].Priority })

	var out []*net.UDPAddr
	seen := make(map[string]struct{})
	add := func(ipStr string, port int) {
		if port < 1 || port > 65535 {
			return
		}
		ap, err := netip.ParseAddr(ipStr)
		if err != nil {
			return
		}
		if ap.Zone() != "" {
			return
		}
		ap = ap.Unmap()
		if ap.IsMulticast() || ap.IsUnspecified() || ap.IsLinkLocalMulticast() || ap.IsInterfaceLocalMulticast() {
			return
		}
		if ap.Is4() && ap.As4()[0] >= 240 {
			return // Reject 240.0.0.0/4 reserved & broadcast 255.255.255.255
		}
		if filter != nil && !filter(ap, uint16(port)) {
			return
		}
		key := fmtAddr(ap.String(), port)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, &net.UDPAddr{IP: net.IP(ap.AsSlice()), Port: port})
	}

	const maxTargets = 16
	// Always include primary srflx/ipv6 base endpoints first so a host with many local
	// interfaces cannot crowd out its external STUN endpoint.
	for _, c := range sorted {
		if c.Scope == "srflx" || c.Scope == "ipv6" {
			add(c.Addr, c.Port)
		}
	}
	for _, c := range sorted {
		if len(out) >= maxTargets {
			break
		}
		add(c.Addr, c.Port)
		// Bounded Symmetric port prediction (±6 strides, <= 12 extra probes per RFC-0001 §5.3).
		if c.PortStride != 0 && c.PortStride >= -16 && c.PortStride <= 16 {
			for step := 1; step <= 6 && len(out) < maxTargets; step++ {
				add(c.Addr, c.Port+step*c.PortStride)
				if len(out) < maxTargets {
					add(c.Addr, c.Port-step*c.PortStride)
				}
			}
		}
	}
	return out
}

func fmtAddr(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}
