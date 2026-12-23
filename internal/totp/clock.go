package totp

import (
	"context"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/idle"
)

// The clock codes are made for: the system's, or, in tests, one that runs
// faster, so waiting for the next time step takes seconds rather than half
// a minute. A test's servers and the scanner must both read it (Now), and
// wait by it (Sleep).
var (
	clockMu sync.RWMutex
	speed   = 1.0
	origin  time.Time
)

// Now returns the clock's time.
func Now() time.Time {
	clockMu.RLock()
	s, o := speed, origin
	clockMu.RUnlock()
	now := time.Now()
	if s == 1 {
		return now
	}
	return o.Add(time.Duration(float64(now.Sub(o)) * s))
}

// Sleep waits d of the clock's time, or until ctx ends.
func Sleep(ctx context.Context, d time.Duration) error {
	clockMu.RLock()
	s := speed
	clockMu.RUnlock()
	if d < 0 {
		d = 0
	}
	return idle.Sleep(ctx, time.Duration(float64(d)/s), "a one-time code")
}

// SpeedUp makes the clock run s times faster from now on, for tests (the
// whole test binary: call it from TestMain). It returns a function that
// puts the system's clock back.
func SpeedUp(s float64) func() {
	clockMu.Lock()
	speed, origin = s, time.Now()
	clockMu.Unlock()
	return func() {
		clockMu.Lock()
		speed, origin = 1, time.Time{}
		clockMu.Unlock()
	}
}
