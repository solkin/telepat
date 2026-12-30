package udpmux

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMuxDemuxAndDualPortSTUN(t *testing.T) {
	rawConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	mux := New(rawConn)
	defer mux.Close()

	// Register punch handler.
	punchCh := make(chan []byte, 1)
	mux.SetPunchHandler(func(pktType byte, payload []byte, _ *net.UDPAddr) {
		if pktType == TypePunchProbe {
			punchCh <- payload
		}
	})

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("sender udp: %v", err)
	}
	defer sender.Close()
	dst := rawConn.LocalAddr().(*net.UDPAddr)

	// 1. Send 29-byte PUNCH_PROBE -> routed to punchHandler, NOT quicCh.
	probe := make([]byte, PunchPktLen)
	probe[0], probe[1], probe[2] = Magic0, Magic1, TypePunchProbe
	_, _ = sender.WriteToUDP(probe, dst)

	select {
	case got := <-punchCh:
		if !bytes.Equal(got, probe) {
			t.Fatal("punch probe payload mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("punch probe not delivered to handler")
	}

	// 2. Send QUIC packet with Fixed Bit = 1 AND RFC 9287 GREASE packet with Fixed Bit = 0 -> both go to ReadFrom!
	q1 := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, 0xAA}
	q2 := []byte{0x03, 0x11, 0x22, 0x33, 0x44, 0x55} // Fixed bit greased to 0
	_, _ = sender.WriteToUDP(q1, dst)
	_, _ = sender.WriteToUDP(q2, dst)

	buf := make([]byte, 128)
	_ = mux.SetReadDeadline(time.Now().Add(time.Second))
	n1, _, err := mux.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n1], q1) {
		t.Fatalf("q1 read failed: n=%d err=%v", n1, err)
	}
	n2, _, err := mux.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n2], q2) {
		t.Fatalf("q2 greased read failed: n=%d err=%v", n2, err)
	}

	// 3. Test Dual-Port STUN classification (simulate Symmetric sequential NAT with +2 port stride).
	startMockSTUN := func(fakePort uint16) string {
		s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("mock stun: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		go func() {
			b := make([]byte, 64)
			for {
				n, from, err := s.ReadFromUDP(b)
				if err != nil {
					return
				}
				if n == BindReqLen && b[0] == Magic0 && b[1] == Magic1 && b[2] == TypeBindReq {
					resp := make([]byte, BindRespV4Len)
					resp[0], resp[1], resp[2] = Magic0, Magic1, TypeBindResp
					copy(resp[3:11], b[3:11])
					resp[11] = AFIPv4
					copy(resp[12:16], net.IPv4(203, 0, 113, 7).To4())
					binary.BigEndian.PutUint16(resp[16:18], fakePort)
					_, _ = s.WriteToUDP(resp, from)
				}
			}
		}()
		return s.LocalAddr().String()
	}

	stun1 := startMockSTUN(40000)
	stun2 := startMockSTUN(40002)
	res, err := mux.ProbeDualPortSTUN(context.Background(), stun1, stun2)
	if err != nil {
		t.Fatalf("probe stun: %v", err)
	}
	if res.NATType != "edm_seq" || res.PortStride != 2 || res.Endpoint != netip.MustParseAddrPort("203.0.113.7:40000") {
		t.Fatalf("unexpected NATResult: %+v", res)
	}
}

func TestMuxRebindPreservesDemuxAndChangesPort(t *testing.T) {
	rawConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	mux := New(rawConn)
	defer mux.Close()

	oldPort := mux.LocalAddr().(*net.UDPAddr).Port
	punchCh := make(chan []byte, 2)
	mux.SetPunchHandler(func(pktType byte, payload []byte, _ *net.UDPAddr) {
		if pktType == TypePunchProbe {
			punchCh <- payload
		}
	})

	if err := mux.Rebind(); err != nil {
		t.Fatalf("rebind failed: %v", err)
	}
	newPort := mux.LocalAddr().(*net.UDPAddr).Port
	if newPort == 0 || newPort == oldPort {
		t.Fatalf("expected new ephemeral port after Rebind (old=%d new=%d)", oldPort, newPort)
	}

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("sender udp: %v", err)
	}
	defer sender.Close()
	newDst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: newPort}

	// Control packet must arrive on new socket.
	probe := make([]byte, PunchPktLen)
	probe[0], probe[1], probe[2] = Magic0, Magic1, TypePunchProbe
	_, _ = sender.WriteToUDP(probe, newDst)
	select {
	case got := <-punchCh:
		if !bytes.Equal(got, probe) {
			t.Fatal("punch probe payload mismatch after rebind")
		}
	case <-time.After(time.Second):
		t.Fatal("punch probe not delivered after rebind")
	}

	// QUIC packet must arrive on ReadFrom after rebind.
	q := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, 0xBB}
	_, _ = sender.WriteToUDP(q, newDst)
	buf := make([]byte, 128)
	_ = mux.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := mux.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], q) {
		t.Fatalf("quic read after rebind failed: n=%d err=%v", n, err)
	}
}
