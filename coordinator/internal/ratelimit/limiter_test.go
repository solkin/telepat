package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestLimiterRefillAndSweep(t *testing.T) {
	now := time.Unix(1766960000, 0)
	lim := New(1.0, 3, 64*4, 30*time.Second)
	lim.SetClock(func() time.Time { return now })

	// Burst of 3 allowed.
	for i := 0; i < 3; i++ {
		if !lim.Allow("1.2.3.4") {
			t.Fatalf("expected token %d to be allowed", i)
		}
	}
	// 4th denied immediately.
	if lim.Allow("1.2.3.4") {
		t.Fatalf("expected 4th immediate request to be denied")
	}

	// Advance 1s -> 1 token refilled.
	now = now.Add(1 * time.Second)
	if !lim.Allow("1.2.3.4") {
		t.Fatalf("expected refilled token after 1s")
	}
	if lim.Allow("1.2.3.4") {
		t.Fatalf("expected second request after 1s to be denied")
	}

	// Advance past staleTTL and sweep.
	now = now.Add(31 * time.Second)
	if removed := lim.Sweep(); removed != 1 {
		t.Fatalf("expected 1 bucket swept, got %d", removed)
	}
}

func TestLimiterBoundedMemoryUnderFlood(t *testing.T) {
	now := time.Unix(1766960000, 0)
	// Max 2 entries per shard -> 128 total.
	lim := New(1.0, 1, 64*2, 10*time.Second)
	lim.SetClock(func() time.Time { return now })

	allowed := 0
	for i := 0; i < 1000; i++ {
		if lim.Allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256)) {
			allowed++
		}
	}
	if allowed > 128 {
		t.Fatalf("expected at most 128 buckets allowed, got %d", allowed)
	}

	// After stale TTL, new keys succeed again.
	now = now.Add(11 * time.Second)
	if !lim.Allow("192.0.2.1") {
		t.Fatalf("expected new key allowed after stale eviction")
	}
}

func TestLimiterConcurrentRace(t *testing.T) {
	lim := New(100, 20, 4096, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				lim.Allow(fmt.Sprintf("peer-%d-%d", id, i%10))
				if i%50 == 0 {
					lim.Sweep()
				}
			}
		}(g)
	}
	wg.Wait()
}
