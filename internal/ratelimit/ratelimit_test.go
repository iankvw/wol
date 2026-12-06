package ratelimit

import (
	"context"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestLimiterWindowAndCounting(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	lim := New(Policy{Limit: 2, Window: 10 * time.Second}, clk.Now, 100)

	r1 := lim.Hit("1.2.3.4")
	if !r1.Allowed || r1.Remaining != 1 || r1.Reset != 10*time.Second || r1.Limit != 2 {
		t.Fatalf("r1 = %+v, unexpected", r1)
	}

	clk.Advance(3500 * time.Millisecond)
	r2 := lim.Hit("1.2.3.4")
	if !r2.Allowed || r2.Remaining != 0 || r2.Reset != 6500*time.Millisecond {
		t.Fatalf("r2 = %+v, unexpected", r2)
	}

	// Third hit is rejected AND increments count (still 10s window from first hit).
	clk.Advance(1500 * time.Millisecond)
	r3 := lim.Hit("1.2.3.4")
	if r3.Allowed || r3.Remaining != 0 || r3.Reset != 5*time.Second {
		t.Fatalf("r3 = %+v, unexpected", r3)
	}

	// Just before window expiry (t = 9.999s)
	clk.Advance(4999 * time.Millisecond)
	if r := lim.Hit("1.2.3.4"); r.Allowed {
		t.Fatalf("expected still blocked right before window expiry")
	}

	// At exact window expiry (t = 10s), window resets.
	clk.Advance(1 * time.Millisecond)
	rReset := lim.Hit("1.2.3.4")
	if !rReset.Allowed || rReset.Remaining != 1 || rReset.Reset != 10*time.Second {
		t.Fatalf("rReset = %+v, expected fresh window", rReset)
	}
}

func TestChainShortRejectDoesNotTouchLong(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	shortLim := New(Policy{Limit: 1, Window: time.Second}, clk.Now, 100)
	longLim := New(Policy{Limit: 20, Window: time.Hour}, clk.Now, 100)
	chain := &Chain{Short: shortLim, Long: longLim}

	r1 := chain.Hit("client-a")
	if !r1.Allowed || r1.Policy != longLim.Policy() || r1.Remaining != 19 {
		t.Fatalf("first hit = %+v, want long policy remaining=19", r1)
	}

	// Immediate second hit hits short limiter and MUST NOT touch long limiter.
	r2 := chain.Hit("client-a")
	if r2.Allowed || !r2.ShortRejected || r2.Policy != shortLim.Policy() || r2.Remaining != 0 {
		t.Fatalf("second hit = %+v, want short rejection", r2)
	}

	// Wait 1 second -> short resets, long should still only have count=1 so remaining becomes 18.
	clk.Advance(time.Second)
	r3 := chain.Hit("client-a")
	if !r3.Allowed || r3.Policy != longLim.Policy() || r3.Remaining != 18 {
		t.Fatalf("third hit = %+v, want long remaining=18 (unchanged by short reject)", r3)
	}
}

func TestLimiterSweepAndMaxKeysFailClosed(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	lim := New(Policy{Limit: 5, Window: 10 * time.Second}, clk.Now, 2)

	if !lim.Hit("k1").Allowed {
		t.Fatalf("k1 should pass")
	}
	if !lim.Hit("k2").Allowed {
		t.Fatalf("k2 should pass")
	}

	// While active, k3 exceeds maxKeys and must fail closed.
	r3 := lim.Hit("k3")
	if r3.Allowed || !r3.Overflowed || r3.Remaining != 0 {
		t.Fatalf("k3 = %+v, want fail-closed Overflowed", r3)
	}

	// Existing keys still work.
	if !lim.Hit("k1").Allowed {
		t.Fatalf("existing key k1 should still work")
	}

	// Advance past expiry; hitting a new key sweeps expired entries and succeeds.
	clk.Advance(10 * time.Second)
	if r := lim.Hit("k3"); !r.Allowed || r.Overflowed {
		t.Fatalf("k3 after expiry = %+v, want Allowed after sweep", r)
	}

	lim.Sweep()
	ctx, cancel := context.WithCancel(context.Background())
	StartSweeper(ctx, 5*time.Millisecond, lim)
	time.Sleep(15 * time.Millisecond)
	cancel()
}
