package httpx

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Many applications (PHP's, by default) answer one request of a session at
// a time: tests sent side by side in the scan's session wait for each
// other. A lane is another session of the scan's own account, signed in
// beside it, for the requests of one of several tests at once (Lane). It's
// watched, and signed in again when lost, as the scan's is.
//
// A site may allow an account one session, or a few: where opening a lane
// ends the scan's session, or the lane doesn't work, none are used.
type lane struct {
	session atomic.Pointer[Session]
	guard   *guardState
}

// lanes are the client's; mu guards all but opening.
type lanes struct {
	opening sync.Mutex // held while one signs in
	mu      sync.Mutex
	main    int // tests in the scan's own session
	free    []*lane
	all     []*lane
	off     bool
	why     string
}

type laneKey struct{}

// laneOf is the lane ctx's requests go in, nil for the scan's session: with
// none, or one that could not be signed in again.
func laneOf(ctx context.Context) *lane {
	l, _ := ctx.Value(laneKey{}).(*lane)
	if l == nil || l.session.Load() == nil {
		return nil
	}
	return l
}

// sessionOf is the session ctx's requests go in.
func (c *Client) sessionOf(ctx context.Context) *Session {
	if l := laneOf(ctx); l != nil {
		return l.session.Load()
	}
	return c.session.Load()
}

// setSessionOf replaces it.
func (c *Client) setSessionOf(ctx context.Context, s *Session) {
	if l := laneOf(ctx); l != nil {
		l.session.Store(s)
		return
	}
	c.session.Store(s)
}

// guardOf is what watches it.
func (c *Client) guardOf(ctx context.Context) *guardState {
	if l := laneOf(ctx); l != nil {
		return l.guard
	}
	return c.guardState()
}

// Lane returns ctx for the requests of a test that only reads, in a session
// nothing else uses meanwhile: the scan's own when no other test has it, or
// one of up to n-1 lanes. With none to be had, it's the scan's, shared. The
// function returned gives it back.
func (c *Client) Lane(ctx context.Context, n int) (context.Context, func()) {
	if gs := c.guardState(); n < 2 || gs == nil || gs.g.Another == nil || laneOf(ctx) != nil {
		return ctx, func() {}
	}
	ls := &c.lanes
	ls.mu.Lock()
	if l := ls.take(); l != nil {
		ls.mu.Unlock()
		return c.inLane(ctx, l)
	}
	open := ls.main > 0 && !ls.off && len(ls.all) < n-1
	if !open {
		defer ls.mu.Unlock()
		return c.inMain(ctx)
	}
	ls.mu.Unlock()
	if ls.opening.TryLock() { // the others go on in the scan's
		ls.mu.Lock()
		open = !ls.off && len(ls.all) < n-1 // another may have opened one meanwhile
		ls.mu.Unlock()
		var l *lane
		if open {
			l = c.openLane(ctx)
		}
		ls.opening.Unlock()
		if l != nil {
			return c.inLane(ctx, l)
		}
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return c.inMain(ctx)
}

// take returns a free lane, or nil when the scan's own session is free, or
// none is (mu held).
func (ls *lanes) take() *lane {
	if ls.main == 0 || ls.off || len(ls.free) == 0 {
		return nil
	}
	l := ls.free[len(ls.free)-1]
	ls.free = ls.free[:len(ls.free)-1]
	return l
}

// inMain is ctx in the scan's session (lanes' mu held).
func (c *Client) inMain(ctx context.Context) (context.Context, func()) {
	c.lanes.main++
	return ctx, sync.OnceFunc(func() {
		c.lanes.mu.Lock()
		c.lanes.main--
		c.lanes.mu.Unlock()
	})
}

func (c *Client) inLane(ctx context.Context, l *lane) (context.Context, func()) {
	return context.WithValue(ctx, laneKey{}, l), sync.OnceFunc(func() {
		ls := &c.lanes
		if l.session.Load() == nil {
			ls.stop("another session of the account couldn't be kept")
		}
		ls.mu.Lock()
		if !ls.off {
			ls.free = append(ls.free, l)
		}
		ls.mu.Unlock()
	})
}

func (ls *lanes) stop(why string) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if !ls.off {
		ls.off, ls.why, ls.free = true, why, nil
	}
}

// Lanes returns how many sessions were opened beside the scan's, and why
// no more were, if they turned out not to work.
func (c *Client) Lanes() (opened int, why string) {
	c.lanes.mu.Lock()
	defer c.lanes.mu.Unlock()
	return len(c.lanes.all), c.lanes.why
}

// openLane signs in beside the scan's session, and makes sure that both
// work; nil when they don't.
func (c *Client) openLane(ctx context.Context) *lane {
	main := c.guardState()
	s, err := main.g.Another(guardCtx(ctx))
	if err != nil || s == nil {
		if ctx.Err() == nil {
			c.lanes.stop("signing in beside the scan's session failed")
		}
		return nil
	}
	main.mu.Lock()
	defer main.mu.Unlock()
	if main.disabled {
		return nil
	}
	if c.lostAt(ctx, main) {
		if ctx.Err() == nil {
			// The account has one session at a time: the new one is the
			// scan's from here on.
			c.lanes.stop("signing in again ended the scan's session")
			c.session.Store(s)
			main.gen++
			main.tokens.newSession(main.gen)
			c.learnTokens(ctx, main)
		}
		return nil
	}
	l := &lane{guard: main.beside()}
	l.guard.lane = l
	l.session.Store(s)
	lctx := context.WithValue(ctx, laneKey{}, l)
	l.guard.mu.Lock()
	defer l.guard.mu.Unlock()
	if c.lostAt(lctx, l.guard) {
		if ctx.Err() == nil {
			c.lanes.stop("another session of the account didn't work")
		}
		return nil
	}
	c.learnTokens(lctx, l.guard)
	c.lanes.mu.Lock()
	c.lanes.all = append(c.lanes.all, l)
	c.lanes.mu.Unlock()
	return l
}

// beside is a guard for another session of the same account: it knows
// what gs does of the site (mu held).
func (gs *guardState) beside() *guardState {
	g := *gs.g
	g.Restore = g.Another
	out := &guardState{g: &g, okPaths: maps.Clone(gs.okPaths), gen: gs.gen + 1, blame: gs.blame, checked: time.Now()}
	out.broken = brokenState{okURL: maps.Clone(gs.broken.okURL), okForm: maps.Clone(gs.broken.okForm), pages: slices.Clone(gs.broken.pages)}
	gs.tokens.mu.Lock()
	defer gs.tokens.mu.Unlock()
	out.tokens.gen = out.gen
	out.tokens.seen, out.tokens.current = maps.Clone(gs.tokens.seen), map[string]string{}
	if out.tokens.seen == nil {
		out.tokens.seen = map[string]int{}
	}
	return out
}
