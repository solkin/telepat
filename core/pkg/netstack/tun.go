package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"telepat/core/pkg/proxy"
)

const (
	DefaultMTU      = 1280
	DefaultDNSIP    = "10.77.0.2"
	defaultNICID    = tcpip.NICID(1)
	udpIdleTimeout  = 60 * time.Second
	maxInFlightTCP  = 1024
	tcpReceiveBufSz = 256 * 1024
)

// Router is implemented by pool.Manager to route intercepted L4 flows through the active Exit peer.
type Router interface {
	DialTCP(ctx context.Context, dst proxy.TargetAddr) (*proxy.TrackedStream, error)
	SendUDP(flowID uint32, dst proxy.TargetAddr, payload []byte) error
	QueryDNS(ctx context.Context, rawQuery []byte) ([]byte, error)
}

type udpFlowEntry struct {
	conn     *gonet.UDPConn
	lastUsed atomic.Int64
}

// Bridge converts raw L3 IP packets on a TUN device (Android VpnService tunFd or in-memory pipe)
// into L4 TCP streams, RFC 9221 UDP datagrams, and virtual Geo-DNS queries using gVisor netstack.
type Bridge struct {
	tun      io.ReadWriteCloser
	router   Router
	dnsIP    netip.Addr
	dropIPv6 bool
	mtu      uint32

	ep    *channel.Endpoint
	stack *stack.Stack

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	flowSeq  atomic.Uint32
	udpMu    sync.RWMutex
	udpFlows map[uint32]*udpFlowEntry
	tunWrtMu sync.Mutex
}

// NewBridge creates and starts the gVisor netstack TUN bridge.
func NewBridge(parentCtx context.Context, tun io.ReadWriteCloser, router Router, mtu int, dnsIPStr string, dropIPv6 bool) (*Bridge, error) {
	if tun == nil || router == nil {
		return nil, errors.New("tun and router are required")
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if dnsIPStr == "" {
		dnsIPStr = DefaultDNSIP
	}
	dnsIP, err := netip.ParseAddr(dnsIPStr)
	if err != nil {
		return nil, err
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	ep := channel.New(1024, uint32(mtu), "")
	if tcpipErr := s.CreateNIC(defaultNICID, ep); tcpipErr != nil {
		s.Close()
		return nil, errors.New(tcpipErr.String())
	}
	if tcpipErr := s.SetPromiscuousMode(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, errors.New(tcpipErr.String())
	}
	if tcpipErr := s.SetSpoofing(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, errors.New(tcpipErr.String())
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	// Enable SACK for better TCP recovery over mobile links.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)

	ctx, cancel := context.WithCancel(parentCtx)
	b := &Bridge{
		tun:      tun,
		router:   router,
		dnsIP:    dnsIP.Unmap(),
		dropIPv6: dropIPv6,
		mtu:      uint32(mtu),
		ep:       ep,
		stack:    s,
		ctx:      ctx,
		cancel:   cancel,
		udpFlows: make(map[uint32]*udpFlowEntry),
	}

	tcpFwd := tcp.NewForwarder(s, tcpReceiveBufSz, maxInFlightTCP, b.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, b.handleUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	b.wg.Add(3)
	go b.tunReadLoop()
	go b.tunWriteLoop()
	go b.udpReaperLoop()
	return b, nil
}

// DeliverUDPDatagram injects a returning RFC 9221 UDP payload back to the originating local UDP flow.
func (b *Bridge) DeliverUDPDatagram(flowID uint32, _ proxy.TargetAddr, payload []byte) {
	b.udpMu.RLock()
	entry := b.udpFlows[flowID]
	b.udpMu.RUnlock()
	if entry == nil {
		return
	}
	entry.lastUsed.Store(time.Now().Unix())
	_, _ = entry.conn.Write(payload)
}

// Close shuts down the netstack bridge and closes the underlying TUN reader/writer.
func (b *Bridge) Close() error {
	b.cancel()
	b.ep.Close()
	if dl, ok := b.tun.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = dl.SetReadDeadline(time.Now())
	}
	err := b.tun.Close()
	b.stack.Close()
	b.udpMu.Lock()
	for id, e := range b.udpFlows {
		_ = e.conn.Close()
		delete(b.udpFlows, id)
	}
	b.udpMu.Unlock()
	b.wg.Wait()
	return err
}

func (b *Bridge) writeTUN(pkt []byte) error {
	b.tunWrtMu.Lock()
	defer b.tunWrtMu.Unlock()
	_, err := b.tun.Write(pkt)
	return err
}

func (b *Bridge) tunReadLoop() {
	defer b.wg.Done()
	buf := make([]byte, b.mtu+128)
	for {
		n, err := b.tun.Read(buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue
		}
		version := buf[0] >> 4
		switch version {
		case 4:
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(append([]byte(nil), buf[:n]...)),
			})
			b.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()

		case 6:
			if b.dropIPv6 {
				// RFC-0001 §6.4 Happy Eyeballs fast-fail: reply with ICMPv6 Administratively Prohibited.
				if reject := buildICMPv6Reject(buf[:n]); reject != nil {
					_ = b.writeTUN(reject)
				}
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(append([]byte(nil), buf[:n]...)),
			})
			b.ep.InjectInbound(ipv6.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}

func (b *Bridge) tunWriteLoop() {
	defer b.wg.Done()
	for {
		pkt := b.ep.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 {
			_ = b.writeTUN(raw)
		}
		view.Release()
		pkt.DecRef()
	}
}

func (b *Bridge) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	if !id.Local.IsValid() {
		r.Complete(true)
		return
	}
	dst := proxy.TargetAddr{IP: id.Local.Addr().Unmap(), Port: id.Local.Port()}

	go func() {
		dialCtx, cancel := context.WithTimeout(b.ctx, 8*time.Second)
		remote, err := b.router.DialTCP(dialCtx, dst)
		cancel()
		if err != nil {
			// Fail-Closed / Anti-SSRF rejected -> send immediate TCP RST to local app!
			r.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			_ = remote.Close()
			r.Complete(true)
			return
		}
		r.Complete(false)

		ep.SocketOptions().SetKeepAlive(true)
		local := gonet.NewTCPConn(&wq, ep)
		defer local.Close()
		defer remote.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(remote, local)
			_ = remote.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(local, remote)
			_ = local.CloseWrite()
		}()
		wg.Wait()
	}()
}

func (b *Bridge) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	if !id.Local.IsValid() {
		return false
	}
	dstIP := id.Local.Addr().Unmap()
	dstPort := id.Local.Port()

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return false
	}
	local := gonet.NewUDPConn(&wq, ep)

	// Virtual Geo-DNS interception (10.77.0.2:53) -> QUIC Control Stream with failover replay!
	if dstPort == 53 && dstIP == b.dnsIP {
		go b.serveVirtualDNS(local)
		return true
	}

	flowID := b.flowSeq.Add(1)
	entry := &udpFlowEntry{conn: local}
	entry.lastUsed.Store(time.Now().Unix())
	b.udpMu.Lock()
	b.udpFlows[flowID] = entry
	b.udpMu.Unlock()

	dst := proxy.TargetAddr{IP: dstIP, Port: dstPort}
	go func() {
		defer func() {
			b.udpMu.Lock()
			delete(b.udpFlows, flowID)
			b.udpMu.Unlock()
			_ = local.Close()
		}()
		buf := make([]byte, 2048)
		for {
			n, err := local.Read(buf)
			if err != nil {
				return
			}
			entry.lastUsed.Store(time.Now().Unix())
			_ = b.router.SendUDP(flowID, dst, buf[:n])
		}
	}()
	return true
}

func (b *Bridge) serveVirtualDNS(local *gonet.UDPConn) {
	defer local.Close()
	_ = local.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := local.Read(buf)
	if err != nil || n == 0 {
		return
	}
	qctx, cancel := context.WithTimeout(b.ctx, 4*time.Second)
	resp, err := b.router.QueryDNS(qctx, buf[:n])
	cancel()
	if err != nil || len(resp) == 0 {
		return
	}
	_, _ = local.Write(resp)
}

func (b *Bridge) udpReaperLoop() {
	defer b.wg.Done()
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-udpIdleTimeout).Unix()
			b.udpMu.Lock()
			for id, e := range b.udpFlows {
				if e.lastUsed.Load() < cutoff {
					_ = e.conn.Close()
					delete(b.udpFlows, id)
				}
			}
			b.udpMu.Unlock()
		}
	}
}

// buildICMPv6Reject builds an ICMPv6 Destination Unreachable (Type 1, Code 1 — Administratively Prohibited)
// packet for fast IPv4 Happy Eyeballs fallback (per RFC-0001 §6.4).
func buildICMPv6Reject(orig []byte) []byte {
	if len(orig) < 40 || (orig[0]>>4) != 6 {
		return nil
	}
	// Do not reply to multicast destinations or ICMPv6 error packets.
	if orig[24] == 0xFF || orig[6] == 58 {
		return nil
	}
	quotedLen := len(orig)
	if quotedLen > 1232 { // 1280 - 40(IPv6) - 8(ICMPv6)
		quotedLen = 1232
	}
	icmpLen := 8 + quotedLen
	pkt := make([]byte, 40+icmpLen)

	// IPv6 header
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(icmpLen))
	pkt[6] = 58 // Next Header: ICMPv6
	pkt[7] = 64 // Hop Limit
	// Swap src/dst
	copy(pkt[8:24], orig[24:40])
	copy(pkt[24:40], orig[8:24])

	// ICMPv6 header: Type=1 (Dest Unreachable), Code=1 (Administratively Prohibited)
	pkt[40] = 1
	pkt[41] = 1
	copy(pkt[48:], orig[:quotedLen])

	// Compute ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message.
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	sum += uint32(icmpLen)
	sum += 58
	for i := 40; i+1 < len(pkt); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	if len(pkt)%2 == 1 {
		sum += uint32(pkt[len(pkt)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[42:44], ^uint16(sum))
	return pkt
}
