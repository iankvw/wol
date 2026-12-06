package relay

import (
	"sync"
	"time"

	"github.com/iankvw/wol/internal/magic"
)

type macEntry struct {
	tokens     int
	lastRefill time.Time
}

// MACBucket enforces a per-MAC token bucket with bounded capacity and refill interval.
type MACBucket struct {
	burst   int
	refill  time.Duration
	maxMACs int
	clock   func() time.Time

	mu      sync.Mutex
	entries map[magic.MAC]*macEntry
}

// NewMACBucket creates a per-MAC token bucket limiter.
func NewMACBucket(burst int, refill time.Duration, clock func() time.Time) *MACBucket {
	if burst <= 0 {
		burst = 3
	}
	if refill <= 0 {
		refill = 10 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	return &MACBucket{
		burst:   burst,
		refill:  refill,
		maxMACs: 100000,
		clock:   clock,
		entries: make(map[magic.MAC]*macEntry),
	}
}

// Allow consumes one token for mac if available.
func (b *MACBucket) Allow(mac magic.MAC) bool {
	now := b.clock()

	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.entries[mac]
	if !ok {
		if len(b.entries) >= b.maxMACs {
			b.sweepLocked(now)
			if len(b.entries) >= b.maxMACs {
				return false
			}
		}
		b.entries[mac] = &macEntry{
			tokens:     b.burst - 1,
			lastRefill: now,
		}
		return true
	}

	if elapsed := now.Sub(e.lastRefill); elapsed >= b.refill {
		added := int(elapsed / b.refill)
		e.tokens = min(b.burst, e.tokens+added)
		if e.tokens == b.burst {
			e.lastRefill = now
		} else {
			e.lastRefill = e.lastRefill.Add(time.Duration(added) * b.refill)
		}
	}

	if e.tokens <= 0 {
		return false
	}
	e.tokens--
	return true
}

func (b *MACBucket) sweepLocked(now time.Time) {
	fullAfter := time.Duration(b.burst) * b.refill
	for mac, e := range b.entries {
		if now.Sub(e.lastRefill) >= fullAfter {
			delete(b.entries, mac)
		}
	}
}

// GlobalLimiter caps total forwarded packets per second across all MACs.
type GlobalLimiter struct {
	pps   int
	clock func() time.Time

	mu        sync.Mutex
	tokens    int
	lastCheck time.Time
}

// NewGlobalLimiter creates a global packets-per-second token bucket limiter.
func NewGlobalLimiter(pps int, clock func() time.Time) *GlobalLimiter {
	if pps <= 0 {
		pps = 10
	}
	if clock == nil {
		clock = time.Now
	}
	return &GlobalLimiter{
		pps:       pps,
		clock:     clock,
		tokens:    pps,
		lastCheck: clock(),
	}
}

// Allow consumes one global transmission token if available.
func (g *GlobalLimiter) Allow() bool {
	now := g.clock()

	g.mu.Lock()
	defer g.mu.Unlock()

	if elapsed := now.Sub(g.lastCheck); elapsed > 0 {
		added := int((int64(elapsed) * int64(g.pps)) / int64(time.Second))
		if added > 0 {
			g.tokens = min(g.pps, g.tokens+added)
			if g.tokens == g.pps {
				g.lastCheck = now
			} else {
				step := time.Duration((int64(added) * int64(time.Second)) / int64(g.pps))
				g.lastCheck = g.lastCheck.Add(step)
			}
		}
	}

	if g.tokens <= 0 {
		return false
	}
	g.tokens--
	return true
}
