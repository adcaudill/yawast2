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
