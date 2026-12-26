// Package idle says when a check waits for something other than the target:
// an email, the next one-time code, a timer. The engine then runs other
// checks in its place, and the report says how long the scan had nothing
// else to do.
package idle

import (
	"context"
	"sync"
	"time"
)

// Tracker is told when a check starts to wait, and for what, and when it
// goes on.
type Tracker interface {
	Idle(reason string)
	Busy()
}

type stateKey struct{}

// state is one check's: it's idle when all its workers wait.
type state struct {
	t       Tracker
	mu      sync.Mutex
	workers int
	waiting int
	idle    bool
}

// update tells the tracker when the check goes idle, or on.
func (s *state) update(reason string, workers, waiting int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workers += workers
	s.waiting += waiting
	now := s.waiting >= s.workers
	switch {
	case now && !s.idle:
		s.t.Idle(reason)
	case !now && s.idle:
		s.t.Busy()
	}
	s.idle = now
}

// Track returns ctx for a check that tells t of its waits.
func Track(ctx context.Context, t Tracker) context.Context {
	return context.WithValue(ctx, stateKey{}, &state{t: t, workers: 1})
}

// Wait marks the check as waiting for reason until the function it returns
// is called. Outside a tracked check it does nothing.
func Wait(ctx context.Context, reason string) (done func()) {
	s, ok := ctx.Value(stateKey{}).(*state)
	if !ok {
		return func() {}
	}
	s.update(reason, 0, 1)
	var once sync.Once
	return func() { once.Do(func() { s.update("", 0, -1) }) }
}

// Sleep waits d, or until ctx ends.
func Sleep(ctx context.Context, d time.Duration, reason string) error {
	defer Wait(ctx, reason)()
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Join counts another worker of the check's, until the function it returns
// is called: the check waits only when each of its workers does.
func Join(ctx context.Context) (leave func()) {
	s, ok := ctx.Value(stateKey{}).(*state)
	if !ok {
		return func() {}
	}
	s.update("", 1, 0)
	return sync.OnceFunc(func() { s.update("its other parts", -1, 0) })
}

// Together runs fns at once and waits for them all; the check waits only
// when each that's still running does.
func Together(ctx context.Context, fns ...func()) {
	s, tracked := ctx.Value(stateKey{}).(*state)
	if tracked {
		// The caller's worker is lent to the first.
		s.update("", len(fns)-1, 0)
	}
	var mu sync.Mutex
	left := len(fns)
	var wg sync.WaitGroup
	for _, f := range fns {
		wg.Go(func() {
			defer func() {
				mu.Lock()
				left--
				last := left == 0
				mu.Unlock()
				if tracked && !last {
					s.update("its other parts", -1, 0)
				}
			}()
			f()
		})
	}
	wg.Wait()
}
