package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"telepat/core/pkg/proxy"
)

// memTUN is a lock-safe in-memory packet ReadWriteCloser simulating Android tun0 without root.
type memTUN struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemTUN() *memTUN {
	return &memTUN{
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (m *memTUN) Read(p []byte) (int, error) {
	select {
	case pkt := <-m.in:
		return copy(p, pkt), nil
	case <-m.closed:
		return 0, io.EOF
	}
}

func (m *memTUN) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case m.out <- cp:
		return len(p), nil
	case <-m.closed:
		return 0, io.ErrClosedPipe
	}
}

func (m *memTUN) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

type fakeRouter struct {
	dnsHandler func(q []byte) ([]byte, error)
	dialErr    error
}

func (r *fakeRouter) DialTCP(_ context.Context, _ proxy.TargetAddr) (*proxy.TrackedStream, error) {
	return nil, r.dialErr
}

func (r *fakeRouter) SendUDP(_ uint32, _ proxy.TargetAddr, _ []byte) error { return nil }

func (r *fakeRouter) QueryDNS(_ context.Context, q []byte) ([]byte, error) {
	return r.dnsHandler(q)
}

func TestBridgeICMPv6RejectAndVirtualDNSAndFailClosedRST(t *testing.T) {
	tun := newMemTUN()
	dnsAnswer := []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	router := &fakeRouter{
		dnsHandler: func(q []byte) ([]byte, error) {
			if len(q) >= 2 && q[0] == 0x12 && q[1] == 0x34 {
				return dnsAnswer, nil
			}
			return nil, errors.New("unexpected query")
		},
		dialErr: errors.New("fail-closed"),
	}

	br, err := NewBridge(context.Background(), tun, router, DefaultMTU, DefaultDNSIP, true)
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	defer br.Close()

	// 1. IPv6 packet injected into TUN -> immediate ICMPv6 Administratively Prohibited reply!
	v6Pkt := make([]byte, 60)
	v6Pkt[0] = 0x60
	binary.BigEndian.PutUint16(v6Pkt[4:6], 20)
	v6Pkt[6] = 6 // TCP
	v6Pkt[7] = 64
	copy(v6Pkt[8:24], netip.MustParseAddr("fd77::1").AsSlice())
	copy(v6Pkt[24:40], netip.MustParseAddr("2606:4700:4700::1111").AsSlice())
	tun.in <- v6Pkt

	select {
	case reply := <-tun.out:
		if len(reply) < 48 || (reply[0]>>4) != 6 || reply[6] != 58 || reply[40] != 1 || reply[41] != 1 {
			t.Fatalf("expected ICMPv6 Type 1 Code 1 reply, got len=%d ver=%d nh=%d type=%d code=%d",
				len(reply), reply[0]>>4, reply[6], reply[40], reply[41])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ICMPv6 reject")
	}

	// 2. Virtual DNS UDP packet to 10.77.0.2:53 -> intercepted & answered via router.QueryDNS!
	dnsReq := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	udpPkt := buildIPv4UDP(
		netip.MustParseAddr("10.77.0.1"), 55555,
		netip.MustParseAddr("10.77.0.2"), 53,
		dnsReq,
	)
	tun.in <- udpPkt

	select {
	case reply := <-tun.out:
		if len(reply) < 28+len(dnsAnswer) || (reply[0]>>4) != 4 || reply[9] != 17 {
			t.Fatalf("expected IPv4 UDP DNS reply, got len=%d proto=%d", len(reply), reply[9])
		}
		payload := reply[28:]
		if payload[0] != 0x12 || payload[1] != 0x34 || payload[2] != 0x81 {
			t.Fatalf("unexpected DNS reply payload: %x", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for virtual DNS reply")
	}

	// 3. TCP SYN when router returns Fail-Closed error -> immediate TCP RST!
	synPkt := buildIPv4TCPSYN(
		netip.MustParseAddr("10.77.0.1"), 44444,
		netip.MustParseAddr("1.1.1.1"), 443,
	)
	tun.in <- synPkt

	select {
	case reply := <-tun.out:
		if len(reply) < 40 || (reply[0]>>4) != 4 || reply[9] != 6 {
			t.Fatalf("expected IPv4 TCP RST reply, got len=%d proto=%d", len(reply), reply[9])
		}
		flags := reply[33]
		if flags&0x04 == 0 {
			t.Fatalf("expected TCP RST flag set, got flags=0x%02x", flags)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Fail-Closed TCP RST")
	}
}

// Regression test: Bridge.Close() MUST unblock an idle OS file descriptor (like Android tunFd)
// immediately without deadlocking in tunReadLoop.
func TestBridgeCloseUnblocksNonBlockingFileImmediately(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer w.Close()

	// Simulate Android detached fd passed to mobile.EnableClientVpn with SetNonblock(fd, true).
	rawFd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatalf("dup: %v", err)
	}
	_ = r.Close()
	if err := syscall.SetNonblock(rawFd, true); err != nil {
		_ = syscall.Close(rawFd)
		t.Fatalf("SetNonblock: %v", err)
	}
	tunFile := os.NewFile(uintptr(rawFd), "fake-tun")

	br, err := NewBridge(context.Background(), tunFile, &fakeRouter{dialErr: errors.New("closed")}, DefaultMTU, DefaultDNSIP, true)
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	// Give tunReadLoop time to enter poll-wait on tunFile.Read().
	time.Sleep(50 * time.Millisecond)

	done := make(chan error, 1)
	go func() { done <- br.Close() }()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Bridge.Close() deadlocked waiting for idle tunReadLoop!")
	}
}

func buildIPv4UDP(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	ip := header.IPv4(pkt[:20])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(total),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     srcIP,
		DstAddr:     dstIP,
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	u := header.UDP(pkt[20:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(8 + len(payload)),
	})
	copy(pkt[28:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(8+len(payload)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return pkt
}

func buildIPv4TCPSYN(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) []byte {
	total := 40
	pkt := make([]byte, total)
	ip := header.IPv4(pkt[:20])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(total),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     srcIP,
		DstAddr:     dstIP,
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	t := header.TCP(pkt[20:])
	t.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1000,
		DataOffset: 20,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), 20)
	t.SetChecksum(^t.CalculateChecksum(xsum))
	return pkt
}
