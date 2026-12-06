package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Policy defines a fixed-window rate limit: at most Limit hits per Window.
type Policy struct {
	Limit  int
	Window time.Duration
}

// Result describes the outcome and header metadata for a single Hit evaluation.
type Result struct {
	Allowed       bool
	Limit         int
	Remaining     int
	Reset         time.Duration
	Policy        Policy
	ShortRejected bool
	Overflowed    bool
}

type entry struct {
	count     int
	expiresAt time.Time
}

// Limiter tracks per-key fixed-window counters in memory.
type Limiter struct {
	policy  Policy
	clock   func() time.Time
	maxKeys int

	mu      sync.Mutex
	entries map[string]*entry
}

// New creates an in-memory fixed-window Limiter. If clock is nil, time.Now is used.
func New(p Policy, clock func() time.Time, maxKeys int) *Limiter {
	if clock == nil {
		clock = time.Now
	}
	if maxKeys <= 0 {
		maxKeys = 100000
	}
	return &Limiter{
		policy:  p,
		clock:   clock,
		maxKeys: maxKeys,
		entries: make(map[string]*entry),
	}
}

// Policy returns the configured Policy.
func (l *Limiter) Policy() Policy {
	return l.policy
}

// Hit records a request for key and returns whether it is within the limit.
// Rejected hits also increment the counter, matching express-rate-limit v7.
func (l *Limiter) Hit(key string) Result {
	now := l.clock()

	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.entries[key]
	if ok && !now.Before(e.expiresAt) {
		e.count = 0
		e.expiresAt = now.Add(l.policy.Window)
	}
	if !ok {
		if len(l.entries) >= l.maxKeys {
			l.sweepLocked(now)
			if len(l.entries) >= l.maxKeys {
				return Result{
					Allowed:    false,
					Limit:      l.policy.Limit,
					Remaining:  0,
					Reset:      l.policy.Window,
					Policy:     l.policy,
					Overflowed: true,
				}
			}
		}
		e = &entry{expiresAt: now.Add(l.policy.Window)}
		l.entries[key] = e
	}

	e.count++
	allowed := e.count <= l.policy.Limit
	remaining := max(l.policy.Limit-e.count, 0)
	reset := max(e.expiresAt.Sub(now), 0)

	return Result{
		Allowed:   allowed,
		Limit:     l.policy.Limit,
		Remaining: remaining,
		Reset:     reset,
		Policy:    l.policy,
	}
}

// Sweep removes all expired key entries from memory.
func (l *Limiter) Sweep() {
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
}

func (l *Limiter) sweepLocked(now time.Time) {
	for k, e := range l.entries {
		if !now.Before(e.expiresAt) {
			delete(l.entries, k)
		}
	}
}

// Chain evaluates Short before Long, matching legacy middleware ordering:
// if Short rejects a request, Long is not evaluated or incremented.
type Chain struct {
	Short *Limiter
	Long  *Limiter
}

// Hit evaluates the limiter chain for key.
func (c *Chain) Hit(key string) Result {
	shortRes := c.Short.Hit(key)
	if !shortRes.Allowed {
		shortRes.ShortRejected = true
		return shortRes
	}
	return c.Long.Hit(key)
}

// StartSweeper periodically sweeps expired keys from limiters until ctx is cancelled.
func StartSweeper(ctx context.Context, interval time.Duration, limiters ...*Limiter) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, lim := range limiters {
					if lim != nil {
						lim.Sweep()
					}
				}
			}
		}
	}()
}
