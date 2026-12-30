package stun

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"telepat/coordinator/internal/ratelimit"
)

func TestSTUNDualPortAndPacketValidation(t *testing.T) {
	lim := ratelimit.New(100, 10, 1024, time.Minute)
	srv, err := Listen([]string{"127.0.0.1:0", "127.0.0.1:0"}, nil, lim)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv.Start(ctx)
	defer func() {
		cancel()
		srv.Wait()
	}()

	ports := srv.Ports()
	if len(ports) != 2 || ports[0] == ports[1] {
		t.Fatalf("expected 2 distinct bound ports, got %v", ports)
	}

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer client.Close()
	clientPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)

	// Query both STUN ports from the same client socket.
	for i, p := range ports {
		txID := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, byte(i)}
		req := make([]byte, BindReqLen)
		req[0] = Magic0
		req[1] = Magic1
		req[2] = TypeBindReq
		copy(req[3:11], txID[:])

		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p}
		if _, err := client.WriteToUDP(req, dst); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP port %d: %v", p, err)
		}
		gotTx, gotAddr, err := ParseBindResp(buf[:n])
		if err != nil {
			t.Fatalf("ParseBindResp: %v", err)
		}
		if !bytes.Equal(gotTx[:], txID[:]) {
			t.Fatalf("txID mismatch: got %x want %x", gotTx, txID)
		}
		if gotAddr.Addr().String() != "127.0.0.1" || gotAddr.Port() != clientPort {
			t.Fatalf("observed addr mismatch: got %s want 127.0.0.1:%d", gotAddr, clientPort)
		}
	}

	// Send invalid/forbidden packets (QUIC Short Header 0x43, QUIC Long Header 0xC0,
	// PUNCH_PROBE 0x03, forbidden RELAY 0x05, truncated, oversized) -> ALL must be silently dropped!
	dst0 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ports[0]}
	badPackets := [][]byte{
		{0x43, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09},             // QUIC Short Header
		{0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05},             // QUIC Long Header
		{Magic0, Magic1, 0x03, 1, 2, 3, 4, 5, 6, 7, 8},                                 // PUNCH_PROBE
		{Magic0, Magic1, 0x05, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},                      // Forbidden RELAY
		{Magic0, Magic1, TypeBindReq, 1, 2, 3},                                         // Truncated
		{Magic0, Magic1, TypeBindReq, 1, 2, 3, 4, 5, 6, 7, 8, 9},                       // Oversized (12B)
	}
	for _, bp := range badPackets {
		_, _ = client.WriteToUDP(bp, dst0)
	}

	_ = client.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, err := client.ReadFromUDP(buf); err == nil {
		t.Fatalf("expected zero response to invalid packets, got %d bytes", n)
	}
	if srv.Dropped.Load() < uint64(len(badPackets)) {
		t.Fatalf("expected >= %d dropped packets, got %d", len(badPackets), srv.Dropped.Load())
	}
}

func TestEncodeParseIPv4MappedAndIPv6(t *testing.T) {
	tx := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	var dst [BindRespV6Len]byte

	// IPv4-mapped IPv6 MUST unmap to IPv4 (18 bytes).
	mapped := netip.MustParseAddr("::ffff:203.0.113.9")
	n := EncodeBindResp(dst[:], tx, mapped, 41205)
	if n != BindRespV4Len {
		t.Fatalf("expected IPv4-mapped to encode as %d bytes, got %d", BindRespV4Len, n)
	}
	_, ap4, err := ParseBindResp(dst[:n])
	if err != nil || !ap4.Addr().Is4() || ap4.Addr().String() != "203.0.113.9" || ap4.Port() != 41205 {
		t.Fatalf("unexpected IPv4 parsed: %v %v", ap4, err)
	}

	// Pure IPv6 encodes as 30 bytes.
	v6 := netip.MustParseAddr("2a01:4f8:c0c:1234::1")
	n6 := EncodeBindResp(dst[:], tx, v6, 53810)
	if n6 != BindRespV6Len {
		t.Fatalf("expected IPv6 to encode as %d bytes, got %d", BindRespV6Len, n6)
	}
	_, ap6, err := ParseBindResp(dst[:n6])
	if err != nil || !ap6.Addr().Is6() || ap6.Addr() != v6 || ap6.Port() != 53810 {
		t.Fatalf("unexpected IPv6 parsed: %v %v", ap6, err)
	}
}
