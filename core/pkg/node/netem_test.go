package node_test

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// NetEmProfile defines steady-state link conditions for a virtual node.
type NetEmProfile struct {
	OneWayDelay  time.Duration // Added to each outbound UDP packet
	Jitter       time.Duration // ±Jitter random variation
	LossPct      float64       // 0..100 random UDP packet loss
	CGNATTimeout time.Duration // 0 = disabled; otherwise drops inbound UDP if idle > timeout
}

// NetEmNode controls both UDP (data/STUN/punch) and Coordinator TCP/WSS faults for one Node.
type NetEmNode struct {
	Name      string
	FakeIP    string // Injected via X-Forwarded-For to Coordinator
	coordAddr string

	blackout atomic.Bool

	mu      sync.Mutex
	profile NetEmProfile
	rng     *rand.Rand

	wsLn       net.Listener
	wsMu       sync.Mutex
	wsSessions map[*wsRelaySession]struct{}
	closed     atomic.Bool
}

type wsRelaySession struct {
	clientConn net.Conn
	serverConn net.Conn
	blackholed atomic.Bool // Permanent half-open blackhole (simulates dead TCP after Wi-Fi<->LTE switch)
}

func newNetEmNode(name, fakeIP, coordTCPAddr string, seed int64, profile NetEmProfile) (*NetEmNode, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	n := &NetEmNode{
		Name:       name,
		FakeIP:     fakeIP,
		coordAddr:  coordTCPAddr,
		profile:    profile,
		rng:        rand.New(rand.NewSource(seed)),
		wsLn:       ln,
		wsSessions: make(map[*wsRelaySession]struct{}),
	}
	go n.serveWSProxy()
	return n, nil
}

// WSURL returns the Coordinator WebSocket URL routed through this node's fault-injecting proxy.
func (n *NetEmNode) WSURL() string {
	return fmt.Sprintf("ws://%s/v1/ws", n.wsLn.Addr().String())
}

// SetBlackout switches complete radio blackout (both UDP and Coordinator TCP blackholed, no FIN/RST).
func (n *NetEmNode) SetBlackout(down bool) {
	n.blackout.Store(down)
}

// SetProfile updates delay, jitter, loss, and CGNAT idle timeout dynamically.
func (n *NetEmNode) SetProfile(p NetEmProfile) {
	n.mu.Lock()
	n.profile = p
	n.mu.Unlock()
}

// BlackholeExistingWS permanently blackholes currently open Coordinator TCP connections
// (exact model of Wi-Fi <-> LTE handoff where old TCP gets no FIN/RST while new dials succeed).
func (n *NetEmNode) BlackholeExistingWS() {
	n.wsMu.Lock()
	for s := range n.wsSessions {
		s.blackholed.Store(true)
	}
	n.wsMu.Unlock()
}

// ResetExistingWS forcefully closes currently open Coordinator TCP connections (RST/FIN).
func (n *NetEmNode) ResetExistingWS() {
	n.wsMu.Lock()
	list := make([]*wsRelaySession, 0, len(n.wsSessions))
	for s := range n.wsSessions {
		list = append(list, s)
	}
	n.wsMu.Unlock()
	for _, s := range list {
		_ = s.clientConn.Close()
		_ = s.serverConn.Close()
	}
}

// PacketConnFactory returns a node.Config.PacketConnFactory creating impaired UDP sockets.
func (n *NetEmNode) PacketConnFactory() func() (net.PacketConn, error) {
	return func() (net.PacketConn, error) {
		raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return nil, err
		}
		return newImpairedPacketConn(raw, n), nil
	}
}

func (n *NetEmNode) Close() {
	if n.closed.Swap(true) {
		return
	}
	_ = n.wsLn.Close()
	n.ResetExistingWS()
}

func (n *NetEmNode) sampleSendParams() (drop bool, delay time.Duration, cgnat time.Duration) {
	if n.blackout.Load() {
		return true, 0, 0
	}
	n.mu.Lock()
	p := n.profile
	if p.LossPct > 0 && n.rng.Float64()*100.0 < p.LossPct {
		n.mu.Unlock()
		return true, 0, p.CGNATTimeout
	}
	delay = p.OneWayDelay
	if p.Jitter > 0 {
		// Uniform in [-Jitter, +Jitter]
		delta := time.Duration(n.rng.Int63n(int64(2*p.Jitter+1))) - p.Jitter
		delay += delta
		if delay < 0 {
			delay = 0
		}
	}
	cgnat = p.CGNATTimeout
	n.mu.Unlock()
	return false, delay, cgnat
}

func (n *NetEmNode) getCGNATTimeout() time.Duration {
	n.mu.Lock()
	d := n.profile.CGNATTimeout
	n.mu.Unlock()
	return d
}

// --- Coordinator Raw TCP/WS Proxy with X-Forwarded-For + Blackhole support ---

func (n *NetEmNode) serveWSProxy() {
	for {
		cConn, err := n.wsLn.Accept()
		if err != nil {
			return
		}
		go n.handleWSConn(cConn)
	}
}

func (n *NetEmNode) handleWSConn(cConn net.Conn) {
	if n.blackout.Load() {
		// Simulate blackhole during dial: hold silently until client times out or blackout ends.
		deadline := time.Now().Add(15 * time.Second)
		for n.blackout.Load() && time.Now().Before(deadline) && !n.closed.Load() {
			time.Sleep(50 * time.Millisecond)
		}
		if n.blackout.Load() || n.closed.Load() {
			_ = cConn.Close()
			return
		}
	}

	sConn, err := net.DialTimeout("tcp", n.coordAddr, 5*time.Second)
	if err != nil {
		_ = cConn.Close()
		return
	}

	// Read HTTP upgrade headers and inject X-Forwarded-For before forwarding to Coordinator.
	br := bufio.NewReader(cConn)
	var hdrBuf strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = cConn.Close()
			_ = sConn.Close()
			return
		}
		if line == "\r\n" || line == "\n" {
			if n.FakeIP != "" {
				hdrBuf.WriteString("X-Forwarded-For: ")
				hdrBuf.WriteString(n.FakeIP)
				hdrBuf.WriteString("\r\n")
			}
			hdrBuf.WriteString(line)
			break
		}
		if !strings.HasPrefix(strings.ToLower(line), "x-forwarded-for:") {
			hdrBuf.WriteString(line)
		}
	}
	if _, err := io.WriteString(sConn, hdrBuf.String()); err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		return
	}

	sess := &wsRelaySession{clientConn: cConn, serverConn: sConn}
	n.wsMu.Lock()
	n.wsSessions[sess] = struct{}{}
	n.wsMu.Unlock()

	defer func() {
		n.wsMu.Lock()
		delete(n.wsSessions, sess)
		n.wsMu.Unlock()
		_ = cConn.Close()
		_ = sConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n.relayTCP(sess, sConn, br)
	}()
	go func() {
		defer wg.Done()
		n.relayTCP(sess, cConn, sConn)
	}()
	wg.Wait()
}

func (n *NetEmNode) relayTCP(sess *wsRelaySession, dst net.Conn, src io.Reader) {
	buf := make([]byte, 16*1024)
	for {
		nr, err := src.Read(buf)
		if nr > 0 {
			// If permanently blackholed (e.g. dead Wi-Fi socket after LTE switch), swallow silently!
			if sess.blackholed.Load() {
				continue
			}
			// If temporarily blacked out, drop bytes silently (TCP blackhole, no FIN/RST).
			if n.blackout.Load() {
				continue
			}
			if _, wErr := dst.Write(buf[:nr]); wErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// --- Impaired UDP PacketConn ---

type impairedPacketConn struct {
	raw    *net.UDPConn
	node   *NetEmNode
	closed atomic.Bool

	natMu   sync.Mutex
	lastOut map[string]time.Time
}

func newImpairedPacketConn(raw *net.UDPConn, node *NetEmNode) *impairedPacketConn {
	return &impairedPacketConn{
		raw:     raw,
		node:    node,
		lastOut: make(map[string]time.Time),
	}
}

func (c *impairedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.raw.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.node.blackout.Load() {
			continue
		}
		if cgnat := c.node.getCGNATTimeout(); cgnat > 0 && addr != nil {
			c.natMu.Lock()
			last, ok := c.lastOut[addr.String()]
			c.natMu.Unlock()
			if !ok || time.Since(last) > cgnat {
				// CGNAT pinhole expired: drop unsolicited inbound UDP packet!
				continue
			}
		}
		return n, addr, nil
	}
}

func (c *impairedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	drop, delay, _ := c.node.sampleSendParams()
	if drop {
		// Silently drop packet (pretend OS transmitted it into the ether).
		return len(p), nil
	}
	if addr != nil {
		c.natMu.Lock()
		c.lastOut[addr.String()] = time.Now()
		c.natMu.Unlock()
	}
	if delay <= 0 {
		return c.raw.WriteTo(p, addr)
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	time.AfterFunc(delay, func() {
		if c.closed.Load() || c.node.blackout.Load() {
			return
		}
		_, _ = c.raw.WriteTo(cp, addr)
	})
	return len(p), nil
}

func (c *impairedPacketConn) Close() error {
	c.closed.Store(true)
	return c.raw.Close()
}

func (c *impairedPacketConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *impairedPacketConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *impairedPacketConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *impairedPacketConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
