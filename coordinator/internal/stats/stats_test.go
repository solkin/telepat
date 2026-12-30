package stats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"telepat/coordinator/internal/protocol"
)

func fakeID(tag byte) string {
	return strings.Repeat(fmt.Sprintf("%02x", tag), 32)
}

func TestColdStartAvailabilityAndFlapPenalty(t *testing.T) {
	now := time.Unix(1766960100, 0) // aligned inside a 300s bucket
	tr, err := New(Options{NowFn: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	target := fakeID(0xAA)
	for i := 0; i < 4; i++ {
		tr.RecordAvailabilityTick([]string{target}, map[string]bool{target: true})
	}

	st := tr.GetPeerStats(target)
	if len(st.Bars) != DefaultBucketCount {
		t.Fatalf("expected %d bars, got %d", DefaultBucketCount, len(st.Bars))
	}
	if st.OnlinePct != 100 || st.ConfidencePct != 0 {
		t.Fatalf("expected online=100 confidence=0 on cold start, got online=%d conf=%d", st.OnlinePct, st.ConfidencePct)
	}
	if st.QualityPct != 70 {
		t.Fatalf("expected cold-start quality capped at 70, got %d", st.QualityPct)
	}

	// Unexpected flaps degrade cold-start score.
	tr.RecordFlap(target)
	tr.RecordFlap(target)
	stFlap := tr.GetPeerStats(target)
	if stFlap.QualityPct >= st.QualityPct {
		t.Fatalf("expected flaps to lower quality: before=%d after=%d", st.QualityPct, stFlap.QualityPct)
	}
}

func TestAntiSlanderAndOutlierResistance(t *testing.T) {
	now := time.Unix(1766960100, 0)
	tr, err := New(Options{NowFn: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	exit := fakeID(0xEE)
	tr.RecordAvailabilityTick([]string{exit}, map[string]bool{exit: true})

	// 3 honest reporters observe 20 Mbps (250 MB in 100s = 20_000 kbps), 35ms RTT, 0% loss, graceful drain.
	for i := byte(1); i <= 3; i++ {
		err := tr.RecordReport(protocol.TelemetryPayload{
			BytesRX:        150_000_000,
			BytesTX:        100_000_000,
			DisconnectKind: "graceful_drain",
			LossPct:        0,
			PeriodSec:      100,
			PunchOK:        true,
			ReporterPeerID: fakeID(i),
			RTTP50MS:       35,
			Seq:            1,
			TargetPeerID:   exit,
			WindowEnd:      now.Unix(),
		})
		if err != nil {
			t.Fatalf("honest report %d: %v", i, err)
		}
	}

	honest := tr.GetPeerStats(exit)
	if honest.QualityPct < 95 {
		t.Fatalf("expected healthy peer quality >= 95 (graceful drain unpenalized), got %d", honest.QualityPct)
	}
	if honest.RecentSpeedKbps != 20_000 || honest.MedianRTTMS != 35 || honest.GracefulDrainsWin != 3 {
		t.Fatalf("unexpected honest metrics: %+v", honest)
	}

	// 1 malicious reporter tries to slander exit with multiple hard_drop + 10s RTT + 100% loss reports.
	attacker := fakeID(0x99)
	for seq := uint64(1); seq <= 3; seq++ {
		now = now.Add(35 * time.Second)
		tr.RecordAvailabilityTick([]string{exit}, map[string]bool{exit: true})
		err := tr.RecordReport(protocol.TelemetryPayload{
			BytesRX:        0,
			BytesTX:        0,
			DisconnectKind: "hard_drop",
			LossPct:        100,
			PeriodSec:      30,
			PunchOK:        false,
			ReporterPeerID: attacker,
			RTTP50MS:       10000,
			Seq:            seq,
			TargetPeerID:   exit,
			WindowEnd:      now.Unix(),
		})
		if err != nil {
			t.Fatalf("attacker report %d: %v", seq, err)
		}
	}

	afterSlander := tr.GetPeerStats(exit)
	// Because each distinct reporter gets 1 equal vote (median), RTT and speed stay completely untouched,
	// and quality remains high despite 3 slander reports from the single attacker!
	if afterSlander.MedianRTTMS != 35 {
		t.Fatalf("slander skewed median RTT: got %d want 35", afterSlander.MedianRTTMS)
	}
	if afterSlander.RecentSpeedKbps != 20_000 {
		t.Fatalf("slander skewed median speed: got %d want 20000", afterSlander.RecentSpeedKbps)
	}
	if afterSlander.PunchSuccessPct != 100 {
		t.Fatalf("single slanderer diluted window punch_success_pct: got %d want 100", afterSlander.PunchSuccessPct)
	}
	if afterSlander.QualityPct < 90 {
		t.Fatalf("single slanderer tanked quality too aggressively: got %d", afterSlander.QualityPct)
	}
	if afterSlander.UniqueReporters != 4 {
		t.Fatalf("expected 4 unique reporters, got %d", afterSlander.UniqueReporters)
	}
}

func TestReplayCadenceRollingBucketsAndAnonymizedSnapshot(t *testing.T) {
	now := time.Unix(1766960100, 0)
	snapPath := filepath.Join(t.TempDir(), "stats.json")
	tr, err := New(Options{
		BucketSec:    300,
		BucketCount:  12,
		SnapshotPath: snapPath,
		NowFn:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rep := fakeID(0x11)
	exit := fakeID(0x22)

	p1 := protocol.TelemetryPayload{
		BytesRX:        10_000_000,
		BytesTX:        2_500_000,
		DisconnectKind: "none",
		LossPct:        2,
		PeriodSec:      10,
		PunchOK:        true,
		ReporterPeerID: rep,
		RTTP50MS:       50,
		Seq:            1,
		TargetPeerID:   exit,
		WindowEnd:      now.Unix(),
	}
	if err := tr.RecordReport(p1); err != nil {
		t.Fatalf("RecordReport p1: %v", err)
	}
	// Stale seq rejected.
	if err := tr.RecordReport(p1); err != ErrStaleSeq {
		t.Fatalf("expected ErrStaleSeq, got %v", err)
	}
	// Too soon (< 30s) rejected even with higher seq.
	p2 := p1
	p2.Seq = 2
	if err := tr.RecordReport(p2); err != ErrPairRateLimit {
		t.Fatalf("expected ErrPairRateLimit, got %v", err)
	}

	// Move 1 bucket forward (5 min) and record another report.
	now = now.Add(5 * time.Minute)
	p2.WindowEnd = now.Unix()
	if err := tr.RecordReport(p2); err != nil {
		t.Fatalf("RecordReport p2: %v", err)
	}

	// Verify 2 chronological bars populated (indices 10 and 11).
	st := tr.GetPeerStats(exit)
	if st.Bars[10].Bytes != 12_500_000 || st.Bars[11].Bytes != 12_500_000 {
		t.Fatalf("expected bars[10] & bars[11] = 12.5MB, got %+v %+v", st.Bars[10], st.Bars[11])
	}
	if st.TotalBytesWindow != 25_000_000 || st.TotalBytesAll != 25_000_000 {
		t.Fatalf("unexpected totals: win=%d all=%d", st.TotalBytesWindow, st.TotalBytesAll)
	}

	// Save snapshot and verify ZERO reporter IDs are written to disk (privacy!).
	if err := tr.SaveSnapshot(); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	rawDisk, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read stats.json: %v", err)
	}
	if strings.Contains(string(rawDisk), rep) {
		t.Fatalf("PRIVACY VIOLATION: reporter PeerID leaked into stats.json")
	}

	// Reload snapshot into fresh Tracker and verify continuity.
	tr2, err := New(Options{
		BucketSec:    300,
		BucketCount:  12,
		SnapshotPath: snapPath,
		NowFn:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	st2 := tr2.GetPeerStats(exit)
	if st2.TotalBytesAll != 25_000_000 || st2.TotalBytesWindow != 25_000_000 || st2.QualityPct != st.QualityPct {
		t.Fatalf("restored stats mismatch: got %+v want %+v", st2, st)
	}

	// Advance 2 hours (past 1h rolling window): window bytes become 0, lifetime total preserved!
	now = now.Add(2 * time.Hour)
	stOld := tr2.GetPeerStats(exit)
	if stOld.TotalBytesWindow != 0 || stOld.TotalBytesAll != 25_000_000 {
		t.Fatalf("expected window=0 lifetime=25MB after 2h, got win=%d all=%d", stOld.TotalBytesWindow, stOld.TotalBytesAll)
	}
}

func TestTrackerConcurrentRace(t *testing.T) {
	now := time.Unix(1766960100, 0)
	tr, _ := New(Options{NowFn: func() time.Time { return now }})
	exit := fakeID(0x55)

	var wg sync.WaitGroup
	for i := byte(1); i <= 12; i++ {
		wg.Add(1)
		go func(id byte) {
			defer wg.Done()
			_ = tr.RecordReport(protocol.TelemetryPayload{
				BytesRX:        5_000_000,
				BytesTX:        1_000_000,
				DisconnectKind: "none",
				LossPct:        1,
				PeriodSec:      10,
				PunchOK:        true,
				ReporterPeerID: fakeID(id),
				RTTP50MS:       45,
				Seq:            1,
				TargetPeerID:   exit,
				WindowEnd:      now.Unix(),
			})
			_ = tr.GetPeerStats(exit)
		}(i)
	}
	wg.Wait()
}
