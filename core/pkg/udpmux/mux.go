package udpmux

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// RFC-0001 §5.1 single-socket UDP demultiplexer constants (RFC 9443 non-colliding with QUIC).
const (
	Magic0 byte = 0x1B // 0b0001_1011 (top two bits 00)
	Magic1 byte = 0x54 // 'T'

	TypeBindReq    byte = 0x01
	TypeBindResp   byte = 0x02
	TypePunchProbe byte = 0x03
	TypePunchAck   byte = 0x04

	AFIPv4 byte = 0x04
	AFIPv6 byte = 0x06

	BindReqLen    = 11
	BindRespV4Len = 18
	BindRespV6Len = 30
	PunchPktLen   = 29 // 2B magic + 1B type + 8B session_id + 2B seq + 16B HMAC
)

type quicPacket struct {
	data []byte
	addr net.Addr
}

// PunchHandler handles incoming 0x1B 0x54 PUNCH_PROBE / PUNCH_ACK control packets.
type PunchHandler func(pktType byte, payload []byte, from *net.UDPAddr)

type connHolder struct {
	conn net.PacketConn
}

// Mux shares a single UDP socket between RFC-0001 control packets (0x1B 0x54: STUN + Hole Punching)
// and QUIC packets (byte[0] & 0x40 != 0), implementing net.PacketConn for quic.Transport.
type Mux struct {
	raw     atomic.Pointer[connHolder]
	factory func() (net.PacketConn, error)
	quicCh  chan quicPacket
	closed  chan struct{}
	closeMu sync.Mutex
	isClose bool

	mu           sync.RWMutex
	readDeadline time.Time
	deadlineWake chan struct{}
	stunWaiters  map[[8]byte]chan netip.AddrPort
	punchHandler PunchHandler
}

// New wraps an existing *net.UDPConn and starts the demultiplexing read loop.
func New(conn *net.UDPConn) *Mux {
	return NewWithFactory(conn, nil)
}

// NewWithFactory wraps a net.PacketConn and uses factory (when non-nil) on Rebind().
func NewWithFactory(conn net.PacketConn, factory func() (net.PacketConn, error)) *Mux {
	m := &Mux{
		factory:      factory,
		quicCh:       make(chan quicPacket, 2048),
		closed:       make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
		stunWaiters:  make(map[[8]byte]chan netip.AddrPort),
	}
	m.raw.Store(&connHolder{conn: conn})
	go m.readLoop(conn)
	return m
}

func (m *Mux) loadConn() net.PacketConn {
	h := m.raw.Load()
	if h == nil {
		return nil
	}
	return h.conn
}

// Rebind atomically replaces the underlying ephemeral UDP socket with a fresh one,
// clearing any stale OS route/conntrack/VPN state while preserving quic.Transport and handlers.
func (m *Mux) Rebind() error {
	var newConn net.PacketConn
	var err error
	if m.factory != nil {
		newConn, err = m.factory()
	} else {
		newConn, err = net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	}
	if err != nil {
		return err
	}
	m.closeMu.Lock()
	if m.isClose {
		m.closeMu.Unlock()
		_ = newConn.Close()
		return net.ErrClosed
	}
	oldHolder := m.raw.Swap(&connHolder{conn: newConn})
	m.closeMu.Unlock()

	go m.readLoop(newConn)
	if oldHolder != nil && oldHolder.conn != nil {
		_ = oldHolder.conn.Close()
	}
	return nil
}

// SetPunchHandler registers the callback for incoming PUNCH_PROBE / PUNCH_ACK packets.
func (m *Mux) SetPunchHandler(fn PunchHandler) {
	m.mu.Lock()
	m.punchHandler = fn
	m.mu.Unlock()
}

// WriteControl sends a raw control UDP packet (STUN / PUNCH) through the shared socket.
func (m *Mux) WriteControl(pkt []byte, dst *net.UDPAddr) error {
	conn := m.loadConn()
	if conn == nil {
		return net.ErrClosed
	}
	_, err := conn.WriteTo(pkt, dst)
	return err
}

func (m *Mux) readLoop(conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, rawAddr, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if n < 3 {
			continue
		}
		raddr, ok := rawAddr.(*net.UDPAddr)
		if !ok {
			continue
		}

		// Demultiplex per RFC-0001 §5.1 & RFC 9443:
		// Control packets start with 0x1B 0x54 and match exact RFC-0001 control frame type & length.
		// All other packets pass through to QUIC (compatible with RFC 9287 Fixed Bit GREASE).
		if isControlPacket(buf[:n]) {
			m.dispatchControl(buf[:n], raddr)
			continue
		}

		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case m.quicCh <- quicPacket{data: cp, addr: raddr}:
		default:
			// Backpressure rather than stalling the UDP control/STUN demux loop.
		}
	}
}

func isControlPacket(pkt []byte) bool {
	if len(pkt) < BindReqLen || pkt[0] != Magic0 || pkt[1] != Magic1 {
		return false
	}
	switch pkt[2] {
	case TypeBindReq:
		return len(pkt) == BindReqLen
	case TypeBindResp:
		return len(pkt) == BindRespV4Len || len(pkt) == BindRespV6Len
	case TypePunchProbe, TypePunchAck:
		return len(pkt) == PunchPktLen
	default:
		return false
	}
}

func (m *Mux) dispatchControl(pkt []byte, from *net.UDPAddr) {
	switch pkt[2] {
	case TypeBindResp:
		txID, ep, err := ParseBindResp(pkt)
		if err != nil {
			return
		}
		m.mu.RLock()
		ch := m.stunWaiters[txID]
		m.mu.RUnlock()
		if ch != nil {
			select {
			case ch <- ep:
			default:
			}
		}

	case TypePunchProbe, TypePunchAck:
		if len(pkt) != PunchPktLen {
			return
		}
		m.mu.RLock()
		fn := m.punchHandler
		m.mu.RUnlock()
		if fn != nil {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			fn(pkt[2], cp, from)
		}
	}
}

// --- net.PacketConn implementation for quic.Transport ---

func (m *Mux) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		m.mu.RLock()
		dl := m.readDeadline
		m.mu.RUnlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, &timeoutErr{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case pkt := <-m.quicCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-m.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-m.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, &timeoutErr{}
		}
	}
}

func (m *Mux) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn := m.loadConn()
	if conn == nil {
		return 0, net.ErrClosed
	}
	return conn.WriteTo(p, addr)
}

func (m *Mux) Close() error {
	m.closeMu.Lock()
	if m.isClose {
		m.closeMu.Unlock()
		return nil
	}
	m.isClose = true
	close(m.closed)
	conn := m.loadConn()
	m.closeMu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (m *Mux) LocalAddr() net.Addr {
	conn := m.loadConn()
	if conn == nil {
		return &net.UDPAddr{}
	}
	return conn.LocalAddr()
}

func (m *Mux) SetDeadline(t time.Time) error {
	_ = m.SetReadDeadline(t)
	return m.SetWriteDeadline(t)
}

func (m *Mux) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDeadline = t
	m.mu.Unlock()
	select {
	case m.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

func (m *Mux) SetWriteDeadline(t time.Time) error {
	conn := m.loadConn()
	if conn == nil {
		return net.ErrClosed
	}
	return conn.SetWriteDeadline(t)
}

type timeoutErr struct{}

func (e *timeoutErr) Error() string   { return "i/o timeout" }
func (e *timeoutErr) Timeout() bool   { return true }
func (e *timeoutErr) Temporary() bool { return true }

// --- Dual-Port STUN helpers ---

// NATResult captures Dual-Port STUN classification per RFC-0001 §4.2.
type NATResult struct {
	NATType    string
	Endpoint   netip.AddrPort
	PortStride int
}

// ProbeDualPortSTUN queries two STUN endpoints from the shared mux socket to classify NAT mapping.
func (m *Mux) ProbeDualPortSTUN(ctx context.Context, addr1, addr2 string) (NATResult, error) {
	ep1, err := m.stunOnce(ctx, addr1)
	if err != nil {
		return NATResult{NATType: "unknown"}, err
	}
	if ep1.Addr().Is6() {
		return NATResult{NATType: "ipv6_direct", Endpoint: ep1}, nil
	}
	if addr2 == "" || addr2 == addr1 {
		return NATResult{NATType: "eim_cone", Endpoint: ep1}, nil
	}
	ep2, err := m.stunOnce(ctx, addr2)
	if err != nil {
		return NATResult{NATType: "eim_cone", Endpoint: ep1}, nil
	}

	localPort := 0
	if ua, ok := m.LocalAddr().(*net.UDPAddr); ok {
		localPort = ua.Port
	}
	if ep1.Addr() == ep2.Addr() && ep1.Port() == ep2.Port() {
		natType := "eim_cone"
		if int(ep1.Port()) == localPort {
			natType = "open"
		}
		return NATResult{NATType: natType, Endpoint: ep1}, nil
	}
	delta := int(ep2.Port()) - int(ep1.Port())
	absDelta := delta
	if absDelta < 0 {
		absDelta = -absDelta
	}
	if absDelta >= 1 && absDelta <= 16 {
		return NATResult{NATType: "edm_seq", Endpoint: ep1, PortStride: delta}, nil
	}
	return NATResult{NATType: "edm_rand", Endpoint: ep1}, nil
}

// KeepaliveSTUN sends a single lightweight BIND_REQ to addr1 to keep CGNAT UDP pinhole alive
// and detect external port changes.
func (m *Mux) KeepaliveSTUN(ctx context.Context, addr1 string) (netip.AddrPort, error) {
	return m.stunOnce(ctx, addr1)
}

func (m *Mux) stunOnce(ctx context.Context, addrStr string) (netip.AddrPort, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	var txID [8]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return netip.AddrPort{}, err
	}
	ch := make(chan netip.AddrPort, 1)
	m.mu.Lock()
	m.stunWaiters[txID] = ch
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.stunWaiters, txID)
		m.mu.Unlock()
	}()

	req := make([]byte, BindReqLen)
	req[0] = Magic0
	req[1] = Magic1
	req[2] = TypeBindReq
	copy(req[3:11], txID[:])

	if err := m.WriteControl(req, udpAddr); err != nil {
		return netip.AddrPort{}, err
	}

	// Retry once after 500ms to survive single UDP packet loss on cellular networks.
	retryTimer := time.NewTimer(500 * time.Millisecond)
	defer retryTimer.Stop()
	timer := time.NewTimer(1600 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case ep := <-ch:
			return ep, nil
		case <-retryTimer.C:
			_ = m.WriteControl(req, udpAddr)
		case <-timer.C:
			return netip.AddrPort{}, errors.New("stun timeout")
		case <-ctx.Done():
			return netip.AddrPort{}, ctx.Err()
		}
	}
}

// ParseBindResp parses an RFC-0001 0x1B 0x54 0x02 BIND_RESP packet.
func ParseBindResp(pkt []byte) (txID [8]byte, ap netip.AddrPort, err error) {
	if len(pkt) < BindRespV4Len || pkt[0] != Magic0 || pkt[1] != Magic1 || pkt[2] != TypeBindResp {
		return txID, netip.AddrPort{}, errors.New("invalid bind_resp")
	}
	copy(txID[:], pkt[3:11])
	switch pkt[11] {
	case AFIPv4:
		if len(pkt) != BindRespV4Len {
			return txID, netip.AddrPort{}, errors.New("bad ipv4 bind_resp length")
		}
		var ip4 [4]byte
		copy(ip4[:], pkt[12:16])
		return txID, netip.AddrPortFrom(netip.AddrFrom4(ip4), binary.BigEndian.Uint16(pkt[16:18])), nil
	case AFIPv6:
		if len(pkt) != BindRespV6Len {
			return txID, netip.AddrPort{}, errors.New("bad ipv6 bind_resp length")
		}
		var ip6 [16]byte
		copy(ip6[:], pkt[12:28])
		return txID, netip.AddrPortFrom(netip.AddrFrom16(ip6), binary.BigEndian.Uint16(pkt[28:30])), nil
	default:
		return txID, netip.AddrPort{}, fmt.Errorf("unknown af 0x%02x", pkt[11])
	}
}
