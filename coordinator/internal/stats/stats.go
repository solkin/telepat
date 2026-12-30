package stats

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"telepat/coordinator/internal/protocol"
)

const (
	DefaultBucketSec   = 300 // 5-minute buckets
	DefaultBucketCount = 12  // 12 * 5m = 60-minute rolling histogram

	maxReportersPerBucket = 64
	maxRecentThanksEvents = 40
	minPairReportInterval = 30  // seconds between reports for the same (reporter, target)
	minPairThanksInterval = 300 // 5-minute cooldown per (from, target) to prevent thanks spam
)

var (
	ErrStaleSeq       = errors.New("telemetry seq must be strictly increasing for (reporter, target)")
	ErrPairRateLimit  = errors.New("telemetry report too frequent for this target peer")
	ErrThanksCooldown = errors.New("thanks cooldown active for this target peer")
)

// Options configures rolling histogram geometry and persistence.
type Options struct {
	BucketSec     int
	BucketCount   int
	SnapshotPath  string // Optional atomic JSON snapshot (anonymized aggregates only; zero reporter IDs)
	NowFn         func() time.Time
}

// reporterVote stores the aggregated contribution of ONE distinct reporter within a single bucket.
// Aggregating per-reporter first prevents a single malicious/outlier reporter from dominating metrics.
type reporterVote struct {
	bytesTotal   uint64
	speedKbpsSum uint64
	rttSum       int64
	lossSum      int64
	punchOK      int
	punchTotal   int
	hardDrops    int
	graceDrains  int
	reports      int
}

type bucketData struct {
	ts int64 // Bucket start unix timestamp (aligned to bucketSec)

	// Server-observed ground-truth availability inside this bucket:
	onlineSamples int // ticks where peer was online & exit_ready
	totalTicks    int // ticks elapsed in this bucket while server observed
	flaps         int // unexpected disconnects observed by server in this bucket

	// Anonymized persisted totals (populated on snapshot restore when per-reporter maps are absent):
	persistedBytes      uint64
	persistedSpeedKbps  uint64
	persistedRTTMS      int
	persistedLossPct    int
	persistedPunchOK    int
	persistedPunchTotal int
	persistedHardDrops  int
	persistedDrains     int
	persistedSamples    int

	// Live in-memory per-reporter votes (NEVER persisted to disk for privacy):
	votes map[string]*reporterVote
}

type peerRecord struct {
	totalBytesAll uint64
	thanksCount   uint64
	recentThanks  []protocol.ThanksEvent
	buckets       map[int64]*bucketData // aligned bucketTS -> data
}

type pairCursor struct {
	lastSeq      uint64
	lastReportAt int64
}

// Persisted snapshot structs (zero reporter identities!).
type persistedBucket struct {
	TS            int64  `json:"ts"`
	OnlineSamples int    `json:"online_samples"`
	TotalTicks    int    `json:"total_ticks"`
	Flaps         int    `json:"flaps"`
	Bytes         uint64 `json:"bytes"`
	SpeedKbps     uint64 `json:"speed_kbps"`
	RTTMS         int    `json:"rtt_ms"`
	LossPct       int    `json:"loss_pct"`
	PunchOK       int    `json:"punch_ok"`
	PunchTotal    int    `json:"punch_total"`
	HardDrops     int    `json:"hard_drops"`
	Drains        int    `json:"drains"`
	Samples       int    `json:"samples"`
}

type persistedPeer struct {
	TotalBytesAll uint64                 `json:"total_bytes_all"`
	ThanksCount   uint64                 `json:"thanks_count,omitempty"`
	RecentThanks  []protocol.ThanksEvent `json:"recent_thanks,omitempty"`
	Buckets       []persistedBucket      `json:"buckets"`
}

type persistedSnapshot struct {
	Version   int                       `json:"version"`
	BucketSec int                       `json:"bucket_sec"`
	Peers     map[string]*persistedPeer `json:"peers"`
}

// Tracker aggregates Zero-Trust peer telemetry and server-observed availability
// into a deterministic Quality Index (0..100%) and rolling bar-chart buckets.
type Tracker struct {
	bucketSec    int
	bucketCount  int
	snapshotPath string
	nowFn        func() time.Time

	mu            sync.RWMutex
	peers         map[string]*peerRecord // targetPeerID -> rolling stats
	cursors       map[string]pairCursor  // "reporter:target" -> anti-replay & per-pair rate limit
	thanksCursors map[string]pairCursor  // "from:target" -> anti-replay & 5m cooldown
}

// New creates a Tracker and restores any existing anonymized snapshot if SnapshotPath is set.
func New(opts Options) (*Tracker, error) {
	if opts.BucketSec <= 0 {
		opts.BucketSec = DefaultBucketSec
	}
	if opts.BucketCount <= 0 {
		opts.BucketCount = DefaultBucketCount
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	t := &Tracker{
		bucketSec:    opts.BucketSec,
		bucketCount:  opts.BucketCount,
		snapshotPath: opts.SnapshotPath,
		nowFn:        nowFn,
		peers:         make(map[string]*peerRecord),
		cursors:       make(map[string]pairCursor),
		thanksCursors: make(map[string]pairCursor),
	}

	if opts.SnapshotPath != "" {
		if err := t.loadSnapshot(); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *Tracker) alignBucket(unixSec int64) int64 {
	bs := int64(t.bucketSec)
	return (unixSec / bs) * bs
}

func (t *Tracker) getOrCreatePeerLocked(peerID string) *peerRecord {
	pr := t.peers[peerID]
	if pr == nil {
		pr = &peerRecord{buckets: make(map[int64]*bucketData)}
		t.peers[peerID] = pr
	}
	return pr
}

func (t *Tracker) getOrCreateBucketLocked(pr *peerRecord, bucketTS int64) *bucketData {
	bd := pr.buckets[bucketTS]
	if bd == nil {
		bd = &bucketData{
			ts:    bucketTS,
			votes: make(map[string]*reporterVote),
		}
		pr.buckets[bucketTS] = bd
	}
	return bd
}

// RecordAvailabilityTick samples server-observed availability for active exit-ready peers
// and prunes buckets older than the rolling window.
func (t *Tracker) RecordAvailabilityTick(knownPeerIDs []string, exitReadySet map[string]bool) {
	now := t.nowFn().Unix()
	curBucket := t.alignBucket(now)
	oldestKeep := curBucket - int64(t.bucketCount-1)*int64(t.bucketSec)

	t.mu.Lock()
	defer t.mu.Unlock()

	for _, pid := range knownPeerIDs {
		pr := t.getOrCreatePeerLocked(pid)
		bd := t.getOrCreateBucketLocked(pr, curBucket)
		bd.totalTicks++
		if exitReadySet[pid] {
			bd.onlineSamples++
		}
		for ts := range pr.buckets {
			if ts < oldestKeep {
				delete(pr.buckets, ts)
			}
		}
	}

	// Prune stale pair cursors (> 1 hour inactive) to keep memory bounded.
	cutoff := now - 3600
	for k, c := range t.cursors {
		if c.lastReportAt < cutoff {
			delete(t.cursors, k)
		}
	}
	for k, c := range t.thanksCursors {
		if c.lastReportAt < cutoff {
			delete(t.thanksCursors, k)
		}
	}
}

// RecordThanks validates per-pair sequence & cooldown and increments target's thanks counter.
func (t *Tracker) RecordThanks(p protocol.ThanksPayload) (uint64, error) {
	return t.RecordThanksWithMeta(p, "", "")
}

// RecordThanksWithMeta validates per-pair sequence & cooldown, increments target's thanks counter,
// and appends a bounded event to target's personal thanks log (only ever exposed to target itself).
func (t *Tracker) RecordThanksWithMeta(p protocol.ThanksPayload, fromName, fromCountry string) (uint64, error) {
	now := t.nowFn().Unix()
	pairKey := p.FromPeerID + ":" + p.TargetPeerID

	t.mu.Lock()
	defer t.mu.Unlock()

	if cur, hasCur := t.thanksCursors[pairKey]; hasCur {
		if p.Seq <= cur.lastSeq {
			return 0, ErrStaleSeq
		}
		if now-cur.lastReportAt < minPairThanksInterval {
			return 0, ErrThanksCooldown
		}
	}

	t.thanksCursors[pairKey] = pairCursor{
		lastSeq:      p.Seq,
		lastReportAt: now,
	}

	pr := t.getOrCreatePeerLocked(p.TargetPeerID)
	pr.thanksCount++
	ev := protocol.ThanksEvent{
		FromName:    fromName,
		FromCountry: fromCountry,
		TS:          now,
	}
	pr.recentThanks = append(pr.recentThanks, ev)
	if len(pr.recentThanks) > maxRecentThanksEvents {
		pr.recentThanks = pr.recentThanks[len(pr.recentThanks)-maxRecentThanksEvents:]
	}
	return pr.thanksCount, nil
}

// GetRecentThanks returns a copy of the newest thanks events for peerID (for self-queries only).
func (t *Tracker) GetRecentThanks(peerID string) []protocol.ThanksEvent {
	t.mu.RLock()
	defer t.mu.RUnlock()
	pr := t.peers[peerID]
	if pr == nil || len(pr.recentThanks) == 0 {
		return nil
	}
	out := make([]protocol.ThanksEvent, len(pr.recentThanks))
	copy(out, pr.recentThanks)
	return out
}

// RecordFlap notes an unexpected server-observed disconnect for an active exit peer.
func (t *Tracker) RecordFlap(peerID string) {
	now := t.nowFn().Unix()
	curBucket := t.alignBucket(now)

	t.mu.Lock()
	defer t.mu.Unlock()

	pr := t.getOrCreatePeerLocked(peerID)
	bd := t.getOrCreateBucketLocked(pr, curBucket)
	bd.flaps++
}

// RecordReport validates per-pair sequence & cadence and folds a signed TelemetryPayload
// into the target peer's rolling histogram. Caller MUST have already verified the
// Ed25519 signature, payload bounds, and that targetPeerID is allowlisted.
func (t *Tracker) RecordReport(p protocol.TelemetryPayload) error {
	now := t.nowFn().Unix()
	pairKey := p.ReporterPeerID + ":" + p.TargetPeerID

	t.mu.Lock()
	defer t.mu.Unlock()

	cur, hasCur := t.cursors[pairKey]
	if hasCur {
		if p.Seq <= cur.lastSeq {
			return ErrStaleSeq
		}
		if now-cur.lastReportAt < minPairReportInterval {
			return ErrPairRateLimit
		}
	}

	t.cursors[pairKey] = pairCursor{
		lastSeq:      p.Seq,
		lastReportAt: now,
	}

	bucketTS := t.alignBucket(p.WindowEnd)
	curBucket := t.alignBucket(now)
	oldestKeep := curBucket - int64(t.bucketCount-1)*int64(t.bucketSec)
	if bucketTS < oldestKeep {
		bucketTS = oldestKeep
	}
	if bucketTS > curBucket {
		bucketTS = curBucket
	}

	pr := t.getOrCreatePeerLocked(p.TargetPeerID)
	bd := t.getOrCreateBucketLocked(pr, bucketTS)

	totalBytes := p.BytesRX + p.BytesTX
	pr.totalBytesAll += totalBytes

	v := bd.votes[p.ReporterPeerID]
	if v == nil {
		if len(bd.votes) >= maxReportersPerBucket {
			// Bucket reporter map bounded to prevent memory exhaustion.
			return nil
		}
		v = &reporterVote{}
		bd.votes[p.ReporterPeerID] = v
	}

	v.bytesTotal += totalBytes
	if p.PunchOK && p.PeriodSec > 0 {
		// kbps = (bytes * 8) / (periodSec * 1000)
		speedKbps := (totalBytes * 8) / (uint64(p.PeriodSec) * 1000)
		v.speedKbpsSum += speedKbps
		v.rttSum += int64(p.RTTP50MS)
		v.lossSum += int64(p.LossPct)
		v.punchOK++
	}
	v.punchTotal++
	switch p.DisconnectKind {
	case "hard_drop":
		v.hardDrops++
	case "graceful_drain":
		v.graceDrains++
	}
	v.reports++
	return nil
}

// GetPeerStats returns an anonymized quality summary and chronological bar-chart buckets.
func (t *Tracker) GetPeerStats(peerID string) protocol.PeerStatsSummary {
	now := t.nowFn().Unix()
	curBucket := t.alignBucket(now)
	bs := int64(t.bucketSec)

	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.computeSummaryLocked(peerID, curBucket, bs)
}

// GetPeersStats returns summaries for all requested PeerIDs in input order.
func (t *Tracker) GetPeersStats(peerIDs []string) []protocol.PeerStatsSummary {
	now := t.nowFn().Unix()
	curBucket := t.alignBucket(now)
	bs := int64(t.bucketSec)

	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]protocol.PeerStatsSummary, 0, len(peerIDs))
	for _, pid := range peerIDs {
		out = append(out, t.computeSummaryLocked(pid, curBucket, bs))
	}
	return out
}

func (t *Tracker) computeSummaryLocked(peerID string, curBucket int64, bs int64) protocol.PeerStatsSummary {
	bars := make([]protocol.StatsBar, t.bucketCount)
	startBucket := curBucket - int64(t.bucketCount-1)*bs

	pr := t.peers[peerID]
	var (
		totalBytesWin  uint64
		totalBytesAll  uint64
		peakSpeedKbps  uint64
		recentSpeeds   []uint64
		allRTTs        []int
		allLosses      []int
		onlineSum      int
		onlineTicksSum int
		punchOKSum     int
		punchTotalSum  int
		hardDropsSum   int
		drainsSum      int
		flapsSum       int
		totalSamples   int
		uniqueRep      = make(map[string]struct{})
	)
	var thanksCount uint64
	if pr != nil {
		totalBytesAll = pr.totalBytesAll
		thanksCount = pr.thanksCount
	}

	for i := 0; i < t.bucketCount; i++ {
		ts := startBucket + int64(i)*bs
		bar := protocol.StatsBar{TS: ts}

		if pr != nil {
			if bd := pr.buckets[ts]; bd != nil {
				agg := aggregateBucket(bd)
				bar = agg.bar

				totalBytesWin += agg.bar.Bytes
				if agg.bar.SpeedKbps > peakSpeedKbps {
					peakSpeedKbps = agg.bar.SpeedKbps
				}
				if agg.bar.Samples > 0 {
					// Collect recent throughput from the last 3 buckets (only buckets with connected traffic).
					if i >= t.bucketCount-3 && agg.punchOK > 0 {
						recentSpeeds = append(recentSpeeds, agg.bar.SpeedKbps)
					}
					if agg.punchOK > 0 {
						allRTTs = append(allRTTs, agg.bar.RTTMS)
						allLosses = append(allLosses, agg.lossPct)
					}
				}

				onlineSum += bd.onlineSamples
				onlineTicksSum += bd.totalTicks
				punchOKSum += agg.punchOK
				punchTotalSum += agg.punchTotal
				hardDropsSum += agg.hardDrops
				drainsSum += agg.drains
				flapsSum += bd.flaps
				totalSamples += agg.bar.Samples

				for repID := range bd.votes {
					uniqueRep[repID] = struct{}{}
				}
			}
		}
		bars[i] = bar
	}

	// If no traffic in last 3 buckets, use latest active bucket speed as recent_speed_kbps.
	var recentSpeed uint64
	if len(recentSpeeds) > 0 {
		recentSpeed = medianUint64(recentSpeeds)
	} else {
		for i := len(bars) - 1; i >= 0; i-- {
			if bars[i].Samples > 0 && bars[i].SpeedKbps > 0 {
				recentSpeed = bars[i].SpeedKbps
				break
			}
		}
	}

	onlinePct := 0
	if onlineTicksSum > 0 {
		onlinePct = clampInt((onlineSum*100)/onlineTicksSum, 0, 100)
	}
	medianRTT := medianInt(allRTTs)
	medianLoss := medianInt(allLosses)
	punchRate, dropRatio := computeWindowReporterRatios(pr, startBucket, t.bucketCount, bs)
	punchSuccessPct := clampInt(int(math.Round(punchRate*100.0)), 0, 100)

	quality := computeQualityIndex(qualityInputs{
		hasTicks:        onlineTicksSum > 0,
		onlinePct:       onlinePct,
		flaps:           flapsSum,
		samples:         totalSamples,
		punchRate:       punchRate,
		punchOK:         punchOKSum,
		dropReporterRat: dropRatio,
		medianRTTMS:     medianRTT,
		medianLossPct:   medianLoss,
		recentSpeedKbps: recentSpeed,
	})

	// Confidence grows with number of samples and unique reporters (caps at 100%).
	// 1 reporter with 5 samples -> ~55%; 3+ reporters with 10+ samples -> 100%.
	repCount := len(uniqueRep)
	if repCount == 0 && totalSamples > 0 {
		repCount = 1 // Restored anonymized snapshot without reporter IDs
	}
	confidence := 0
	if totalSamples > 0 {
		samplePart := math.Min(1.0, float64(totalSamples)/10.0) * 60.0
		repPart := math.Min(1.0, float64(repCount)/3.0) * 40.0
		confidence = clampInt(int(math.Round(samplePart+repPart)), 10, 100)
	}

	return protocol.PeerStatsSummary{
		PeerID:            peerID,
		QualityPct:        quality,
		ConfidencePct:     confidence,
		OnlinePct:         onlinePct,
		RecentSpeedKbps:   recentSpeed,
		PeakSpeedKbps:     peakSpeedKbps,
		TotalBytesWindow:  totalBytesWin,
		TotalBytesAll:     totalBytesAll,
		MedianRTTMS:       medianRTT,
		LossPct:           medianLoss,
		PunchSuccessPct:   punchSuccessPct,
		HardDropsWindow:   hardDropsSum,
		GracefulDrainsWin: drainsSum,
		UniqueReporters:   repCount,
		ThanksCount:       thanksCount,
		BucketSec:         t.bucketSec,
		Bars:              bars,
	}
}

type bucketAggregate struct {
	bar        protocol.StatsBar
	lossPct    int
	punchOK    int
	punchTotal int
	hardDrops  int
	drains     int
}

func aggregateBucket(bd *bucketData) bucketAggregate {
	onlinePct := 0
	if bd.totalTicks > 0 {
		onlinePct = clampInt((bd.onlineSamples*100)/bd.totalTicks, 0, 100)
	}

	var (
		bytesTotal uint64 = bd.persistedBytes
		punchOK           = bd.persistedPunchOK
		punchTotal        = bd.persistedPunchTotal
		hardDrops         = bd.persistedHardDrops
		drains            = bd.persistedDrains
		samples           = bd.persistedSamples
		speeds            []uint64
		rtts              []int
		losses            []int
	)
	if bd.persistedSamples > 0 {
		speeds = append(speeds, bd.persistedSpeedKbps)
		rtts = append(rtts, bd.persistedRTTMS)
		losses = append(losses, bd.persistedLossPct)
	}

	// Each distinct reporter contributes 1 equal vote (anti-slander & outlier resistance).
	var (
		punchRates          []float64
		reportersWithDrop   int
		distinctVoteCount   int
	)
	if bd.persistedSamples > 0 && bd.persistedPunchTotal > 0 {
		punchRates = append(punchRates, float64(bd.persistedPunchOK)/float64(bd.persistedPunchTotal))
		distinctVoteCount++
		if bd.persistedHardDrops > 0 {
			reportersWithDrop++
		}
	}

	for _, v := range bd.votes {
		bytesTotal += v.bytesTotal
		punchOK += v.punchOK
		punchTotal += v.punchTotal
		hardDrops += v.hardDrops
		drains += v.graceDrains
		samples += v.reports
		distinctVoteCount++
		if v.punchTotal > 0 {
			punchRates = append(punchRates, float64(v.punchOK)/float64(v.punchTotal))
		}
		if v.hardDrops > 0 {
			reportersWithDrop++
		}
		if v.punchOK > 0 {
			speeds = append(speeds, v.speedKbpsSum/uint64(v.punchOK))
			rtts = append(rtts, int(v.rttSum/int64(v.punchOK)))
			losses = append(losses, int(v.lossSum/int64(v.punchOK)))
		}
	}

	medSpeed := medianUint64(speeds)
	medRTT := medianInt(rtts)
	medLoss := medianInt(losses)
	medPunchRate := medianFloat64(punchRates)
	dropRatio := 0.0
	if distinctVoteCount > 0 {
		dropRatio = float64(reportersWithDrop) / float64(distinctVoteCount)
	}

	q := computeQualityIndex(qualityInputs{
		hasTicks:        bd.totalTicks > 0,
		onlinePct:       onlinePct,
		flaps:           bd.flaps,
		samples:         samples,
		punchRate:       medPunchRate,
		punchOK:         punchOK,
		dropReporterRat: dropRatio,
		medianRTTMS:     medRTT,
		medianLossPct:   medLoss,
		recentSpeedKbps: medSpeed,
	})

	return bucketAggregate{
		bar: protocol.StatsBar{
			TS:         bd.ts,
			QualityPct: q,
			SpeedKbps:  medSpeed,
			Bytes:      bytesTotal,
			RTTMS:      medRTT,
			OnlinePct:  onlinePct,
			Samples:    samples,
		},
		lossPct:    medLoss,
		punchOK:    punchOK,
		punchTotal: punchTotal,
		hardDrops:  hardDrops,
		drains:     drains,
	}
}

type qualityInputs struct {
	hasTicks        bool
	onlinePct       int
	flaps           int
	samples         int
	punchRate       float64 // 0..1 median reporter punch success rate
	punchOK         int
	dropReporterRat float64 // 0..1 fraction of distinct reporters that observed a hard_drop
	medianRTTMS     int
	medianLossPct   int
	recentSpeedKbps uint64
}

func computeWindowReporterRatios(pr *peerRecord, startBucket int64, count int, bs int64) (medianPunchRate float64, dropRatio float64) {
	if pr == nil {
		return 0, 0
	}
	type repTotals struct {
		punchOK    int
		punchTotal int
		hardDrop   bool
	}
	byRep := make(map[string]*repTotals)
	var persistedOK, persistedTotal int
	persistedDrop := false

	for i := 0; i < count; i++ {
		bd := pr.buckets[startBucket+int64(i)*bs]
		if bd == nil {
			continue
		}
		persistedOK += bd.persistedPunchOK
		persistedTotal += bd.persistedPunchTotal
		if bd.persistedHardDrops > 0 {
			persistedDrop = true
		}
		for repID, v := range bd.votes {
			rt := byRep[repID]
			if rt == nil {
				rt = &repTotals{}
				byRep[repID] = rt
			}
			rt.punchOK += v.punchOK
			rt.punchTotal += v.punchTotal
			if v.hardDrops > 0 {
				rt.hardDrop = true
			}
		}
	}

	rates := make([]float64, 0, len(byRep)+1)
	drops := 0
	totalVoters := 0

	for _, rt := range byRep {
		totalVoters++
		if rt.hardDrop {
			drops++
		}
		if rt.punchTotal > 0 {
			rates = append(rates, float64(rt.punchOK)/float64(rt.punchTotal))
		}
	}
	if totalVoters == 0 && persistedTotal > 0 {
		totalVoters = 1
		if persistedDrop {
			drops = 1
		}
		rates = append(rates, float64(persistedOK)/float64(persistedTotal))
	}

	if totalVoters == 0 {
		return 0, 0
	}
	return medianFloat64(rates), float64(drops) / float64(totalVoters)
}

// computeQualityIndex computes a deterministic 0..100% quality index:
//   - Availability & stability (server-observed): 30%
//   - Reliability (median reporter punch success minus hard-drop reporter ratio; graceful DRAIN NOT penalized): 30%
//   - Latency & packet loss: 20%
//   - Throughput (smooth curve up to 20 Mbps): 20%
// When no peer telemetry exists yet, caps at 70% based on server-observed availability alone.
func computeQualityIndex(in qualityInputs) int {
	// 1. Availability & stability (0..100).
	avail := 100.0
	if in.hasTicks {
		avail = float64(in.onlinePct)
	} else if in.samples == 0 {
		return 0
	}
	// Each unexpected flap reduces availability score by 12 points.
	avail = math.Max(0, avail-float64(in.flaps)*12.0)

	if in.samples == 0 {
		// Cold-start peer with server uptime only: cap at 70% until verified by peer telemetry.
		return clampInt(int(math.Round(avail*0.70)), 0, 70)
	}

	// 2. Reliability: median reporter P2P punch rate minus proportional hard-drop penalty (max -50).
	rel := in.punchRate * 100.0
	rel = math.Max(0, rel-in.dropReporterRat*50.0)

	// 3. Latency & loss (only meaningful if at least one punch succeeded).
	lat := 0.0
	speed := 0.0
	if in.punchOK > 0 {
		// <= 40ms -> 100; >= 500ms -> 0; linear in between.
		if in.medianRTTMS <= 40 {
			lat = 100.0
		} else if in.medianRTTMS < 500 {
			lat = 100.0 * (1.0 - float64(in.medianRTTMS-40)/460.0)
		}
		lossFactor := math.Max(0, 1.0-float64(in.medianLossPct)/100.0)
		lat *= lossFactor

		// 4. Throughput: idle healthy link starts at 30, scales logarithmically to 100 at 20 Mbps.
		if in.recentSpeedKbps == 0 {
			speed = 30.0
		} else {
			// log10(1 + kbps) / log10(1 + 20000) mapped to [30, 100]
			ratio := math.Min(1.0, math.Log10(1.0+float64(in.recentSpeedKbps))/math.Log10(1.0+20000.0))
			speed = 30.0 + 70.0*ratio
		}
	}

	score := 0.30*avail + 0.30*rel + 0.20*lat + 0.20*speed
	return clampInt(int(math.Round(score)), 0, 100)
}

// SaveSnapshot atomically persists anonymized aggregates (NO reporter IDs) to disk.
func (t *Tracker) SaveSnapshot() error {
	if t.snapshotPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(t.snapshotPath), 0o700); err != nil {
		return fmt.Errorf("create stats dir: %w", err)
	}

	now := t.nowFn().Unix()
	curBucket := t.alignBucket(now)
	oldestKeep := curBucket - int64(t.bucketCount-1)*int64(t.bucketSec)

	t.mu.RLock()
	snap := persistedSnapshot{
		Version:   1,
		BucketSec: t.bucketSec,
		Peers:     make(map[string]*persistedPeer, len(t.peers)),
	}
	for pid, pr := range t.peers {
		pp := &persistedPeer{
			TotalBytesAll: pr.totalBytesAll,
			ThanksCount:   pr.thanksCount,
			RecentThanks:  append([]protocol.ThanksEvent(nil), pr.recentThanks...),
			Buckets:       make([]persistedBucket, 0, len(pr.buckets)),
		}
		for ts, bd := range pr.buckets {
			if ts < oldestKeep {
				continue
			}
			agg := aggregateBucket(bd)
			pp.Buckets = append(pp.Buckets, persistedBucket{
				TS:            ts,
				OnlineSamples: bd.onlineSamples,
				TotalTicks:    bd.totalTicks,
				Flaps:         bd.flaps,
				Bytes:         agg.bar.Bytes,
				SpeedKbps:     agg.bar.SpeedKbps,
				RTTMS:         agg.bar.RTTMS,
				LossPct:       agg.lossPct,
				PunchOK:       agg.punchOK,
				PunchTotal:    agg.punchTotal,
				HardDrops:     agg.hardDrops,
				Drains:        agg.drains,
				Samples:       agg.bar.Samples,
			})
		}
		sort.Slice(pp.Buckets, func(i, j int) bool { return pp.Buckets[i].TS < pp.Buckets[j].TS })
		snap.Peers[pid] = pp
	}
	t.mu.RUnlock()

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal stats snapshot: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.snapshotPath), ".stats-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp stats: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, t.snapshotPath)
}

func (t *Tracker) loadSnapshot() error {
	raw, err := os.ReadFile(t.snapshotPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read stats snapshot: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var snap persistedSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("parse stats snapshot: %w", err)
	}
	if snap.BucketSec != t.bucketSec {
		// Bucket geometry changed: preserve lifetime bytes & thanks, start fresh buckets.
		for pid, pp := range snap.Peers {
			t.peers[pid] = &peerRecord{
				totalBytesAll: pp.TotalBytesAll,
				thanksCount:   pp.ThanksCount,
				recentThanks:  append([]protocol.ThanksEvent(nil), pp.RecentThanks...),
				buckets:       make(map[int64]*bucketData),
			}
		}
		return nil
	}
	for pid, pp := range snap.Peers {
		pr := &peerRecord{
			totalBytesAll: pp.TotalBytesAll,
			thanksCount:   pp.ThanksCount,
			recentThanks:  append([]protocol.ThanksEvent(nil), pp.RecentThanks...),
			buckets:       make(map[int64]*bucketData, len(pp.Buckets)),
		}
		for _, pb := range pp.Buckets {
			pr.buckets[pb.TS] = &bucketData{
				ts:                  pb.TS,
				onlineSamples:       pb.OnlineSamples,
				totalTicks:          pb.TotalTicks,
				flaps:               pb.Flaps,
				persistedBytes:      pb.Bytes,
				persistedSpeedKbps:  pb.SpeedKbps,
				persistedRTTMS:      pb.RTTMS,
				persistedLossPct:    pb.LossPct,
				persistedPunchOK:    pb.PunchOK,
				persistedPunchTotal: pb.PunchTotal,
				persistedHardDrops:  pb.HardDrops,
				persistedDrains:     pb.Drains,
				persistedSamples:    pb.Samples,
				votes:               make(map[string]*reporterVote),
			}
		}
		t.peers[pid] = pr
	}
	return nil
}

func medianInt(vals []int) int {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]int, len(vals))
	copy(cp, vals)
	sort.Ints(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func medianUint64(vals []uint64) uint64 {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]uint64, len(vals))
	copy(cp, vals)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return cp[mid-1]/2 + cp[mid]/2 + (cp[mid-1]%2+cp[mid]%2)/2
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]float64, len(vals))
	copy(cp, vals)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2.0
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
