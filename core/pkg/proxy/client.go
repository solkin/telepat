package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

var (
	ErrSessionClosed = errors.New("client peer session closed")
	ErrPeerDraining  = errors.New("exit peer is draining")
)

type dnsResult struct {
	status byte
	wire   []byte
	err    error
}

// PeerSession wraps an established mTLS 1.3 QUIC connection from Client to a single Exit peer.
// Supports Control Stream heartbeats (adaptive active 1s / idle 15s), DRAIN detection,
// 0-RTT TCP streams, RFC 9221 UDP datagrams, and in-flight DNS tracking for failover replay.
type PeerSession struct {
	PeerID string
	conn   *quic.Conn
	ctrl   *quic.Stream
	ctrlMu sync.Mutex

	activeMode   atomic.Bool
	draining     atomic.Bool
	closed       atomic.Bool
	activeFlows  atomic.Int32
	lastRTTMS    atomic.Int32
	lastLoadPct  atomic.Int32
	lastBatPct   atomic.Int32
	lastTraffic  atomic.Int64
	lastRxNano   atomic.Int64
	lastPongNano atomic.Int64
	rxBytes      atomic.Int64
	txBytes      atomic.Int64
	missedPings  atomic.Int32
	stallFired   atomic.Bool

	cancel context.CancelFunc
	done   chan struct{}
	wakeCh chan struct{}

	// Callbacks for Pool Manager
	onDrain    func(graceMs uint16, reason byte)
	onDead     func(reason string)
	onDatagram func(flowID uint32, from TargetAddr, payload []byte)
	stallMu    sync.RWMutex
	onStall    func()

	dnsSeq     atomic.Uint32
	dnsMu      sync.Mutex
	dnsWaiters map[uint16]chan dnsResult

	pongMu      sync.Mutex
	pongWaiters map[int64]chan struct{}

	// Active TCP streams tracked so Hard Failover can reset them immediately (no 60s hangs!).
	streamsMu     sync.Mutex
	activeStreams map[*quic.Stream]struct{}
}

// NewPeerSession opens Control Stream (Stream 0) on an established QUIC connection and starts background loops.
func NewPeerSession(
	parentCtx context.Context,
	peerID string,
	conn *quic.Conn,
	active bool,
	onDrain func(graceMs uint16, reason byte),
	onDead func(reason string),
	onDatagram func(flowID uint32, from TargetAddr, payload []byte),
) (*PeerSession, error) {
	openCtx, cancelOpen := context.WithTimeout(parentCtx, 3*time.Second)
	ctrl, err := conn.OpenStreamSync(openCtx)
	cancelOpen()
	if err != nil {
		return nil, fmt.Errorf("open control stream: %w", err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	ps := &PeerSession{
		PeerID:        peerID,
		conn:          conn,
		ctrl:          ctrl,
		cancel:        cancel,
		done:          make(chan struct{}),
		wakeCh:        make(chan struct{}, 1),
		onDrain:       onDrain,
		onDead:        onDead,
		onDatagram:    onDatagram,
		dnsWaiters:    make(map[uint16]chan dnsResult),
		pongWaiters:   make(map[int64]chan struct{}),
		activeStreams: make(map[*quic.Stream]struct{}),
	}
	ps.activeMode.Store(active)
	now := time.Now()
	ps.lastTraffic.Store(now.Unix())
	ps.lastRxNano.Store(now.UnixNano())
	ps.lastPongNano.Store(now.UnixNano())

	modeByte := ModeStandby
	if active {
		modeByte = ModeActive
	}
	_ = ps.sendControl(CtrlModeSwitch, []byte{modeByte})

	go ps.controlReadLoop()
	go ps.heartbeatLoop(ctx)
	go ps.datagramReadLoop(ctx)
	// Immediate RTT probe so UI gets real ping right away instead of waiting for first DPD tick.
	go ps.ProbeAlive(900 * time.Millisecond)
	return ps, nil
}

func (ps *PeerSession) SetActive(active bool) {
	wasActive := ps.activeMode.Swap(active)
	modeByte := ModeStandby
	if active {
		modeByte = ModeActive
		ps.lastTraffic.Store(time.Now().Unix())
		ps.stallFired.Store(false)
		if !wasActive {
			ps.WakeHeartbeat()
		}
	}
	_ = ps.sendControl(CtrlModeSwitch, []byte{modeByte})
}

// SetOnStall registers Phase-1 DPD callback fired on first missed active probe (before hard reset),
// allowing Pool Manager to execute a make-before-break Soft Handover to a verified Hot Standby.
func (ps *PeerSession) SetOnStall(fn func()) {
	ps.stallMu.Lock()
	ps.onStall = fn
	ps.stallMu.Unlock()
}

// WakeHeartbeat interrupts the current heartbeat sleep timer so the next probe runs immediately.
func (ps *PeerSession) WakeHeartbeat() {
	select {
	case ps.wakeCh <- struct{}{}:
	default:
	}
}

// RecentlyAlive returns true if this session received a PONG or inbound data within window.
func (ps *PeerSession) RecentlyAlive(window time.Duration) bool {
	if ps.closed.Load() {
		return false
	}
	last := max(ps.lastRxNano.Load(), ps.lastPongNano.Load())
	return time.Since(time.Unix(0, last)) <= window
}

func (ps *PeerSession) IsDraining() bool { return ps.draining.Load() }
func (ps *PeerSession) IsClosed() bool   { return ps.closed.Load() }
func (ps *PeerSession) RTTMS() int       { return int(ps.lastRTTMS.Load()) }
func (ps *PeerSession) RXBytes() int64   { return ps.rxBytes.Load() }
func (ps *PeerSession) TXBytes() int64   { return ps.txBytes.Load() }

func (ps *PeerSession) sendControl(fType byte, payload []byte) error {
	ps.ctrlMu.Lock()
	defer ps.ctrlMu.Unlock()
	if ps.closed.Load() {
		return ErrSessionClosed
	}
	return WriteControlFrame(ps.ctrl, fType, payload)
}

// ProbeAlive sends an immediate PING and waits up to timeout for PONG (used to verify Coordinator PEER_OFFLINE hints!).
func (ps *PeerSession) ProbeAlive(timeout time.Duration) bool {
	if ps.closed.Load() {
		return false
	}
	ts := time.Now().UnixMicro()
	ch := make(chan struct{}, 1)
	ps.pongMu.Lock()
	ps.pongWaiters[ts] = ch
	ps.pongMu.Unlock()
	defer func() {
		ps.pongMu.Lock()
		delete(ps.pongWaiters, ts)
		ps.pongMu.Unlock()
	}()

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(ts))
	if err := ps.sendControl(CtrlPing, buf[:]); err != nil {
		return false
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		return false
	case <-ps.done:
		return false
	}
}

// DialTCP opens a 0-RTT QUIC stream for dst and waits for the 1-byte Exit status.
func (ps *PeerSession) DialTCP(ctx context.Context, dst TargetAddr) (*TrackedStream, error) {
	if ps.closed.Load() {
		return nil, ErrSessionClosed
	}
	if ps.draining.Load() {
		return nil, ErrPeerDraining
	}

	hdr, err := EncodeStreamHeader(CmdTCP, dst)
	if err != nil {
		return nil, err
	}
	stream, err := ps.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(hdr); err != nil {
		stream.CancelWrite(1)
		stream.CancelRead(1)
		return nil, err
	}

	// Read 1-byte Exit status response.
	var status [1]byte
	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetReadDeadline(dl)
	}
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		stream.CancelWrite(1)
		stream.CancelRead(1)
		return nil, err
	}
	_ = stream.SetReadDeadline(time.Time{})

	if status[0] != StatusOK {
		_ = stream.Close()
		switch status[0] {
		case StatusDestForbidden:
			return nil, fmt.Errorf("exit rejected destination (ERR_DEST_FORBIDDEN)")
		case StatusQuotaExceeded:
			return nil, fmt.Errorf("exit quota exceeded (ERR_QUOTA_EXCEEDED)")
		case StatusDraining:
			ps.draining.Store(true)
			return nil, ErrPeerDraining
		default:
			return nil, fmt.Errorf("exit dial failed (status=0x%02x)", status[0])
		}
	}

	ps.activeFlows.Add(1)
	ps.lastTraffic.Store(time.Now().Unix())
	ps.streamsMu.Lock()
	ps.activeStreams[stream] = struct{}{}
	ps.streamsMu.Unlock()

	return &TrackedStream{stream: stream, sess: ps}, nil
}

// SendUDP sends a UDP datagram over RFC 9221 QUIC Datagrams.
func (ps *PeerSession) SendUDP(flowID uint32, dst TargetAddr, payload []byte) error {
	if ps.closed.Load() {
		return ErrSessionClosed
	}
	dg, err := EncodeUDPDatagram(flowID, dst, payload)
	if err != nil {
		return err
	}
	if err := ps.conn.SendDatagram(dg); err != nil {
		return err
	}
	ps.txBytes.Add(int64(len(payload)))
	ps.lastTraffic.Store(time.Now().Unix())
	return nil
}

// QueryDNS forwards a raw DNS wire query over the Control Stream to the Exit's local DNS resolver.
func (ps *PeerSession) QueryDNS(ctx context.Context, rawQuery []byte) ([]byte, error) {
	if ps.closed.Load() {
		return nil, ErrSessionClosed
	}
	reqID := uint16(ps.dnsSeq.Add(1))
	ch := make(chan dnsResult, 1)
	ps.dnsMu.Lock()
	ps.dnsWaiters[reqID] = ch
	ps.dnsMu.Unlock()
	defer func() {
		ps.dnsMu.Lock()
		delete(ps.dnsWaiters, reqID)
		ps.dnsMu.Unlock()
	}()

	payload := make([]byte, 2+len(rawQuery))
	binary.BigEndian.PutUint16(payload[0:2], reqID)
	copy(payload[2:], rawQuery)
	if err := ps.sendControl(CtrlDNSReq, payload); err != nil {
		return nil, err
	}
	ps.lastTraffic.Store(time.Now().Unix())

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		if res.status != StatusOK {
			return nil, fmt.Errorf("exit dns error status 0x%02x", res.status)
		}
		return res.wire, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-ps.done:
		return nil, ErrSessionClosed
	}
}

// ResetAllStreams immediately cancels all active TCP streams (used on Hard Failover
// so local apps receive immediate TCP RST instead of hanging for 60s).
func (ps *PeerSession) ResetAllStreams() {
	ps.streamsMu.Lock()
	for st := range ps.activeStreams {
		st.CancelRead(0xFF)
		st.CancelWrite(0xFF)
		delete(ps.activeStreams, st)
	}
	ps.streamsMu.Unlock()
}

// Close closes the QUIC connection and wakes all waiters.
func (ps *PeerSession) Close(reason string) {
	if ps.closed.Swap(true) {
		return
	}
	ps.ResetAllStreams()
	ps.cancel()
	_ = ps.conn.CloseWithError(0, reason)
	close(ps.done)
}

func (ps *PeerSession) markDead(reason string) {
	if ps.closed.Swap(true) {
		return
	}
	ps.ResetAllStreams()
	ps.cancel()
	_ = ps.conn.CloseWithError(1, reason)
	close(ps.done)
	if ps.onDead != nil {
		go ps.onDead(reason)
	}
}

func (ps *PeerSession) controlReadLoop() {
	for {
		fType, payload, err := ReadControlFrame(ps.ctrl)
		if err != nil {
			ps.markDead("control stream closed")
			return
		}
		ps.lastRxNano.Store(time.Now().UnixNano())
		switch fType {
		case CtrlPong:
			if len(payload) >= 8 {
				sentUS := int64(binary.BigEndian.Uint64(payload[0:8]))
				rtt := (time.Now().UnixMicro() - sentUS) / 1000
				if rtt >= 0 && rtt < 30000 {
					ps.lastRTTMS.Store(int32(rtt))
				}
				if len(payload) >= 10 {
					ps.lastLoadPct.Store(int32(payload[8]))
					ps.lastBatPct.Store(int32(payload[9]))
				}
				ps.missedPings.Store(0)
				ps.stallFired.Store(false)
				ps.lastPongNano.Store(time.Now().UnixNano())
				ps.pongMu.Lock()
				if ch := ps.pongWaiters[sentUS]; ch != nil {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
				ps.pongMu.Unlock()
			}

		case CtrlDrain:
			if len(payload) >= 3 {
				graceMs := binary.BigEndian.Uint16(payload[0:2])
				reason := payload[2]
				ps.draining.Store(true)
				if ps.onDrain != nil {
					go ps.onDrain(graceMs, reason)
				}
			}

		case CtrlDNSResp:
			if len(payload) >= 3 {
				reqID := binary.BigEndian.Uint16(payload[0:2])
				status := payload[2]
				wire := append([]byte(nil), payload[3:]...)
				ps.dnsMu.Lock()
				ch := ps.dnsWaiters[reqID]
				ps.dnsMu.Unlock()
				if ch != nil {
					select {
					case ch <- dnsResult{status: status, wire: wire}:
					default:
					}
				}
			}
		}
	}
}

var (
	dpdActiveInterval = 700 * time.Millisecond
	dpdIdleInterval   = 6 * time.Second
	dpdProbeTimeout   = 850 * time.Millisecond
	dpdRecentRxGrace  = 900 * time.Millisecond
	dpdRetryBackoff   = 250 * time.Millisecond
)

func (ps *PeerSession) heartbeatLoop(ctx context.Context) {
	// Two-phase adaptive DPD:
	// - Active Primary: 700ms interval, Phase-1 stall callback on 1st miss (~1.0-1.5s) for
	//   make-before-break Soft Handover, Phase-2 hard death on 3rd miss (~3.1-3.8s).
	// - Hot Standby: 6s interval keeps mobile CGNAT pinholes open and evicts zombies in < 9s.
	for {
		interval := dpdIdleInterval
		if ps.missedPings.Load() > 0 {
			interval = dpdRetryBackoff
		} else if ps.activeMode.Load() && (ps.activeFlows.Load() > 0 || time.Now().Unix()-ps.lastTraffic.Load() <= 10) {
			interval = dpdActiveInterval
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-ps.done:
			t.Stop()
			return
		case <-ps.wakeCh:
			t.Stop()
		case <-t.C:
		}

		if !ps.ProbeAlive(dpdProbeTimeout) {
			// Active inbound bytes/datagrams/control frames prove the Exit is alive even if
			// Stream 0 PONG was delayed behind data congestion or mobile radio wakeup.
			if time.Since(time.Unix(0, ps.lastRxNano.Load())) < dpdRecentRxGrace {
				ps.missedPings.Store(0)
				ps.stallFired.Store(false)
				continue
			}
			missed := ps.missedPings.Add(1)
			if missed == 1 && ps.activeMode.Load() && !ps.draining.Load() {
				if ps.stallFired.CompareAndSwap(false, true) {
					ps.stallMu.RLock()
					fn := ps.onStall
					ps.stallMu.RUnlock()
					if fn != nil {
						go fn()
					}
				}
			}
			if missed >= 3 {
				ps.markDead("dpd 3 missed heartbeats")
				return
			}
		} else {
			ps.missedPings.Store(0)
			ps.stallFired.Store(false)
		}
	}
}

func (ps *PeerSession) datagramReadLoop(ctx context.Context) {
	for {
		raw, err := ps.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		ps.lastRxNano.Store(time.Now().UnixNano())
		flowID, from, payload, err := DecodeUDPDatagram(raw)
		if err != nil {
			continue
		}
		ps.rxBytes.Add(int64(len(payload)))
		if ps.onDatagram != nil {
			ps.onDatagram(flowID, from, payload)
		}
	}
}

// TrackedStream wraps *quic.Stream to account for RX/TX bytes and clean stream tracking.
type TrackedStream struct {
	stream *quic.Stream
	sess   *PeerSession
	closed atomic.Bool
}

func (ts *TrackedStream) Read(p []byte) (int, error) {
	n, err := ts.stream.Read(p)
	if n > 0 {
		now := time.Now()
		ts.sess.rxBytes.Add(int64(n))
		ts.sess.lastTraffic.Store(now.Unix())
		ts.sess.lastRxNano.Store(now.UnixNano())
	}
	return n, err
}

func (ts *TrackedStream) Write(p []byte) (int, error) {
	n, err := ts.stream.Write(p)
	if n > 0 {
		ts.sess.txBytes.Add(int64(n))
		ts.sess.lastTraffic.Store(time.Now().Unix())
	}
	return n, err
}

func (ts *TrackedStream) CloseWrite() error {
	return ts.stream.Close()
}

func (ts *TrackedStream) Close() error {
	if ts.closed.Swap(true) {
		return nil
	}
	ts.sess.activeFlows.Add(-1)
	ts.sess.streamsMu.Lock()
	delete(ts.sess.activeStreams, ts.stream)
	ts.sess.streamsMu.Unlock()
	ts.stream.CancelRead(0)
	return ts.stream.Close()
}
