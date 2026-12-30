package ratelimit

import (
	"hash/fnv"
	"sync"
	"time"
)

const numShards = 64

type bucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

type shard struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

// Limiter is a sharded, memory-bounded token bucket rate limiter.
// Safe for high-concurrency UDP/WSS workloads with untrusted keys (e.g., source IPs).
type Limiter struct {
	ratePerSec float64
	burst      float64
	maxPerShard int
	staleTTL   time.Duration
	nowFn      func() time.Time
	shards     [numShards]shard
}

// New creates a sharded Limiter allowing ratePerSec tokens/s with the given burst.
// maxEntries bounds total memory across all shards to prevent OOM under IP-spoofing floods.
func New(ratePerSec float64, burst int, maxEntries int, staleTTL time.Duration) *Limiter {
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	if burst < 1 {
		burst = 1
	}
	if maxEntries < numShards {
		maxEntries = numShards * 64
	}
	if staleTTL <= 0 {
		staleTTL = 5 * time.Minute
	}
	l := &Limiter{
		ratePerSec:  ratePerSec,
		burst:       float64(burst),
		maxPerShard: maxEntries / numShards,
		staleTTL:    staleTTL,
		nowFn:       time.Now,
	}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	return l
}

// SetClock overrides the time source (intended for deterministic tests).
func (l *Limiter) SetClock(fn func() time.Time) {
	l.nowFn = fn
}

func shardIndex(key string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return h.Sum32() & (numShards - 1)
}

// Allow consumes 1 token for key and reports whether the request is permitted.
func (l *Limiter) Allow(key string) bool {
	now := l.nowFn()
	s := &l.shards[shardIndex(key)]

	s.mu.Lock()
	defer s.mu.Unlock()

	b, ok := s.buckets[key]
	if !ok {
		if len(s.buckets) >= l.maxPerShard {
			l.evictLocked(s, now)
			// If shard is still full after stale eviction, fail closed for new keys
			// to keep memory strictly bounded under DDoS.
			if len(s.buckets) >= l.maxPerShard {
				return false
			}
		}
		s.buckets[key] = &bucket{
			tokens:   l.burst - 1,
			lastRef:  now,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.ratePerSec
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRef = now
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Sweep removes expired buckets across all shards.
func (l *Limiter) Sweep() int {
	now := l.nowFn()
	removed := 0
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		removed += l.evictLocked(s, now)
		s.mu.Unlock()
	}
	return removed
}

func (l *Limiter) evictLocked(s *shard, now time.Time) int {
	removed := 0
	for k, b := range s.buckets {
		if now.Sub(b.lastSeen) >= l.staleTTL {
			delete(s.buckets, k)
			removed++
		}
	}
	return removed
}
