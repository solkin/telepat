package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"telepat/coordinator/internal/ratelimit"
)

// RFC-0001 §5.1 UDP demultiplexer constants (RFC 9443 non-colliding with QUIC).
const (
	Magic0 byte = 0x1B // 0b0001_1011 (top two bits 00)
	Magic1 byte = 0x54 // 'T'

	TypeBindReq  byte = 0x01
	TypeBindResp byte = 0x02

	AFIPv4 byte = 0x04
	AFIPv6 byte = 0x06

	BindReqLen    = 11 // 2B magic + 1B type + 8B tx_id
	BindRespV4Len = 18 // 2B magic + 1B type + 8B tx_id + 1B af + 4B ip + 2B port
	BindRespV6Len = 30 // 2B magic + 1B type + 8B tx_id + 1B af + 16B ip + 2B port
)

// Server implements RFC-0001 §4.2 Dual-Port / Dual-IP STUN endpoint discovery.
// Per INV-1, it NEVER relays, forwards, or proxies any data-plane traffic.
type Server struct {
	logger  *slog.Logger
	limiter *ratelimit.Limiter
	conns   []*net.UDPConn
	ports   []int
	wg      sync.WaitGroup

	// Counters for observability/testing.
	Handled atomic.Uint64
	Dropped atomic.Uint64
}

// Listen binds all configured UDP STUN sockets (at least 2 for NAT classification).
func Listen(addrs []string, logger *slog.Logger, limiter *ratelimit.Limiter) (*Server, error) {
	if len(addrs) == 0 {
		return nil, errors.New("at least one STUN address is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if limiter == nil {
		// RFC-0001 §3.3.A: <= 60 BIND_REQ / min per IP, bounded memory.
		limiter = ratelimit.New(1.0, 15, 65536, 5*time.Minute)
	}

	s := &Server{
		logger:  logger,
		limiter: limiter,
		conns:   make([]*net.UDPConn, 0, len(addrs)),
		ports:   make([]int, 0, len(addrs)),
	}

	for _, addrStr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("resolve udp %q: %w", addrStr, err)
		}
		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("listen udp %q: %w", addrStr, err)
		}
		local := conn.LocalAddr().(*net.UDPAddr)
		s.conns = append(s.conns, conn)
		s.ports = append(s.ports, local.Port)
	}
	return s, nil
}

// Ports returns the actual bound UDP ports in listener order.
func (s *Server) Ports() []int {
	out := make([]int, len(s.ports))
	copy(out, s.ports)
	return out
}

// Addrs returns the bound UDP local addresses.
func (s *Server) Addrs() []string {
	out := make([]string, len(s.conns))
	for i, c := range s.conns {
		out[i] = c.LocalAddr().String()
	}
	return out
}

// Start launches listener goroutines and runs until ctx is cancelled or Close is called.
func (s *Server) Start(ctx context.Context) {
	for _, conn := range s.conns {
		s.wg.Add(1)
		go s.serveConn(conn)
	}

	// Periodic limiter sweep to bound memory under random spoofed-IP traffic.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(2 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				s.Close()
				return
			case <-t.C:
				s.limiter.Sweep()
			}
		}
	}()
}

// Wait blocks until all STUN listener goroutines have exited.
func (s *Server) Wait() {
	s.wg.Wait()
}

// Close closes all bound UDP sockets.
func (s *Server) Close() {
	for _, c := range s.conns {
		_ = c.Close()
	}
}

func (s *Server) serveConn(conn *net.UDPConn) {
	defer s.wg.Done()
	// Small read buffer: valid BIND_REQ is strictly 11 bytes; anything larger is dropped.
	var readBuf [64]byte
	var respBuf [BindRespV6Len]byte

	for {
		n, raddr, err := conn.ReadFromUDPAddrPort(readBuf[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("stun read error", "err", err)
			continue
		}

		// Strict validation: exact length, magic 0x1B 0x54, type BIND_REQ (0x01).
		// Silently drop everything else (zero amplification, zero relay).
		if n != BindReqLen || readBuf[0] != Magic0 || readBuf[1] != Magic1 || readBuf[2] != TypeBindReq {
			s.Dropped.Add(1)
			continue
		}

		ip := raddr.Addr().Unmap()
		if !ip.IsValid() {
			s.Dropped.Add(1)
			continue
		}

		if !s.limiter.Allow(ip.String()) {
			s.Dropped.Add(1)
			continue
		}

		respLen := EncodeBindResp(respBuf[:], readBuf[3:11], ip, raddr.Port())
		if respLen == 0 {
			s.Dropped.Add(1)
			continue
		}

		if _, err := conn.WriteToUDPAddrPort(respBuf[:respLen], raddr); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.Handled.Add(1)
	}
}

// EncodeBindResp writes a BIND_RESP packet into dst (must be at least BindRespV6Len bytes).
// Returns the number of bytes written (18 for IPv4, 30 for IPv6), or 0 on invalid input.
func EncodeBindResp(dst []byte, txID []byte, ip netip.Addr, port uint16) int {
	if len(txID) != 8 || !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(dst) < BindRespV4Len {
			return 0
		}
		dst[0] = Magic0
		dst[1] = Magic1
		dst[2] = TypeBindResp
		copy(dst[3:11], txID)
		dst[11] = AFIPv4
		ip4 := ip.As4()
		copy(dst[12:16], ip4[:])
		binary.BigEndian.PutUint16(dst[16:18], port)
		return BindRespV4Len
	}
	if ip.Is6() {
		if len(dst) < BindRespV6Len {
			return 0
		}
		dst[0] = Magic0
		dst[1] = Magic1
		dst[2] = TypeBindResp
		copy(dst[3:11], txID)
		dst[11] = AFIPv6
		ip6 := ip.As16()
		copy(dst[12:28], ip6[:])
		binary.BigEndian.PutUint16(dst[28:30], port)
		return BindRespV6Len
	}
	return 0
}

// ParseBindResp decodes a BIND_RESP packet for client/test verification.
func ParseBindResp(pkt []byte) (txID [8]byte, addrPort netip.AddrPort, err error) {
	if len(pkt) < BindRespV4Len {
		return txID, netip.AddrPort{}, errors.New("bind_resp too short")
	}
	if pkt[0] != Magic0 || pkt[1] != Magic1 || pkt[2] != TypeBindResp {
		return txID, netip.AddrPort{}, errors.New("invalid bind_resp header")
	}
	copy(txID[:], pkt[3:11])
	switch pkt[11] {
	case AFIPv4:
		if len(pkt) != BindRespV4Len {
			return txID, netip.AddrPort{}, errors.New("invalid ipv4 bind_resp length")
		}
		var ip4 [4]byte
		copy(ip4[:], pkt[12:16])
		port := binary.BigEndian.Uint16(pkt[16:18])
		return txID, netip.AddrPortFrom(netip.AddrFrom4(ip4), port), nil
	case AFIPv6:
		if len(pkt) != BindRespV6Len {
			return txID, netip.AddrPort{}, errors.New("invalid ipv6 bind_resp length")
		}
		var ip6 [16]byte
		copy(ip6[:], pkt[12:28])
		port := binary.BigEndian.Uint16(pkt[28:30])
		return txID, netip.AddrPortFrom(netip.AddrFrom16(ip6), port), nil
	default:
		return txID, netip.AddrPort{}, fmt.Errorf("unknown address family 0x%02x", pkt[11])
	}
}
