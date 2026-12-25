package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ErrTargetDown is returned, without sending, for requests made while the
// target isn't answering (see health).
var ErrTargetDown = errors.New("not sent: the target stopped responding")

var (
	// downAfter is how many requests in a row may get no response before
	// the target's health is checked.
	downAfter int64 = 20
	// healthTimeout bounds the health check's request.
	healthTimeout = 10 * time.Second
	// recheckEvery is how often a target that stopped responding is asked
	// again.
	recheckEvery = 30 * time.Second
)

// health watches whether the target answers at all: a run of requests
// with no response is checked with a plain request for the target
// (Options.HealthURL); if that fails too, the target is down, and requests
// fail at once (ErrTargetDown) rather than each waiting out its timeout,
// until a check every recheckEvery finds it answering again. A scan that
// took a target down (Mealie's database connections, all held by jobs it
// started) reports it, rather than waiting on it for the rest of the scan.
type health struct {
	failures atomic.Int64 // in a row
	down     atomic.Bool

	mu       sync.Mutex
	checked  time.Time
	since    time.Time // when the target was found down, first
	lastURL  string    // the last request that got no response then
	held     atomic.Int64
	restored int
}

// TargetDown says whether, and since when, the target stopped responding
// during the scan, the last request that got no response, how many
// requests weren't sent, and how often it answered again.
type TargetDown struct {
	Since    time.Time
	LastURL  string
	Held     int64
	Restored int
	Down     bool // still down at the end
}

// TargetHealth returns what happened to the target's availability, and
// whether it ever stopped responding.
func (c *Client) TargetHealth() (TargetDown, bool) {
	h := &c.health
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.since.IsZero() {
		return TargetDown{}, false
	}
	return TargetDown{Since: h.since, LastURL: h.lastURL, Held: h.held.Load(), Restored: h.restored, Down: h.down.Load()}, true
}

// healthGate returns ErrTargetDown for a request while the target is down
// (checking again, now and then).
func (c *Client) healthGate(ctx context.Context) error {
	h := &c.health
	if !h.down.Load() || c.opts.HealthURL == "" {
		return nil
	}
	h.mu.Lock()
	due := time.Since(h.checked) >= recheckEvery
	if due {
		h.checked = time.Now()
	}
	h.mu.Unlock()
	if due && c.alive(ctx) {
		h.mu.Lock()
		h.down.Store(false)
		h.failures.Store(0)
		h.restored++
		h.mu.Unlock()
		return nil
	}
	h.held.Add(1)
	return ErrTargetDown
}

// healthRecord notes a request's outcome: a response, or none (failed).
func (c *Client) healthRecord(ctx context.Context, url string, failed bool) {
	h := &c.health
	if !failed {
		h.failures.Store(0)
		return
	}
	if c.opts.HealthURL == "" || h.failures.Add(1) < downAfter || h.down.Load() {
		return
	}
	h.mu.Lock()
	if h.down.Load() || time.Since(h.checked) < healthTimeout {
		h.mu.Unlock()
		return
	}
	h.checked = time.Now()
	h.mu.Unlock()
	if c.alive(ctx) {
		h.failures.Store(0)
		return
	}
	h.mu.Lock()
	h.down.Store(true)
	if h.since.IsZero() {
		h.since, h.lastURL = time.Now(), url
	}
	h.mu.Unlock()
}

// alive reports whether the target answers a plain request at all (any
// status), within healthTimeout.
func (c *Client) alive(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.opts.HealthURL, nil)
	if err != nil {
		return true
	}
	if c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	return true
}

// ErrTooSlow is returned, without sending, for requests to an address that
// was given up on: nearly every answer took it very long, or never came.
var ErrTooSlow = errors.New("not sent: the address takes too long to answer")

var (
	// slowAnswer is how long an answer takes to count toward giving the
	// address up; slowRun and slowSpent how many in a row do, and how long
	// they took together. A delay under test is followed by a quick answer.
	slowAnswer = 5 * time.Second
	slowRun    = 10
	slowSpent  = 75 * time.Second
)

// slowness finds the addresses that take very long whatever they're asked:
// a page that a payload, or what a scan stored, sends into a loop until the
// server's limits end it (OpenEMR's patient tracker). An application that
// answers one request of a session at a time holds every other for as long.
type slowness struct {
	mu     sync.Mutex
	routes map[string]*slowRoute
}

type slowRoute struct {
	n      int
	spent  time.Duration
	gaveUp bool
	held   int64
}

// record notes how long an address took, and reports whether to give it up
// (giveUp): never while another has been slow more often, which this one
// only waited for.
func (s *slowness) record(key string, d time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.routes[key]
	if d < slowAnswer {
		if r != nil && !r.gaveUp {
			delete(s.routes, key)
		}
		return false
	}
	if r == nil {
		r = &slowRoute{}
		if s.routes == nil {
			s.routes = map[string]*slowRoute{}
		}
		s.routes[key] = r
	}
	r.n++
	r.spent += d
	if r.gaveUp || r.n < slowRun || r.spent < slowSpent {
		return false
	}
	for _, o := range s.routes {
		if !o.gaveUp && o.n > r.n {
			return false
		}
	}
	return true
}

// noteSlow records how long an answer took, or didn't come, and gives the
// address up when it's that address that is slow, not the whole target.
func (c *Client) noteSlow(ctx context.Context, key string, d time.Duration) {
	if ctx.Err() != nil || !c.slow.record(key, d) {
		return
	}
	start := time.Now()
	quick := c.opts.HealthURL == "" || c.alive(ctx) && time.Since(start) < slowAnswer
	c.slow.mu.Lock()
	defer c.slow.mu.Unlock()
	if r := c.slow.routes[key]; r != nil {
		if quick {
			r.gaveUp = true
			// The others may only have waited for it.
			for _, o := range c.slow.routes {
				if !o.gaveUp {
					o.n, o.spent = 0, 0
				}
			}
		} else {
			r.n, r.spent = 0, 0
		}
	}
}

// hold reports whether an address was given up on, and counts the request.
func (s *slowness) hold(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.routes[key]
	if r == nil || !r.gaveUp {
		return false
	}
	r.held++
	return true
}

func (s *slowness) gaveUp(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.routes[key]
	return r != nil && r.gaveUp
}

// SlowRoutes are the addresses (method and path) given up on for taking too
// long, and how many requests to each weren't sent.
func (c *Client) SlowRoutes() map[string]int64 {
	c.slow.mu.Lock()
	defer c.slow.mu.Unlock()
	out := map[string]int64{}
	for k, r := range c.slow.routes {
		if r.gaveUp {
			out[k] = r.held
		}
	}
	return out
}
