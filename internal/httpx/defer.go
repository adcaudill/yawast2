package httpx

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// A request to a path or route the target refuses as too many, paused for
// long (BookStack's exports: a few a minute, then Retry-After: 60), answers
// ErrThrottled at once, so its caller goes on. These let the caller come
// back to it: a context that counts such answers, and when the path will
// be answered again.

type throttledCountKey struct{}

// WithThrottledCount returns ctx counting the requests made with it that
// were answered ErrThrottled.
func WithThrottledCount(ctx context.Context) (context.Context, *atomic.Int64) {
	n := &atomic.Int64{}
	return context.WithValue(ctx, throttledCountKey{}, n), n
}

func countThrottled(ctx context.Context) {
	if n, ok := ctx.Value(throttledCountKey{}).(*atomic.Int64); ok {
		n.Add(1)
	}
}

// RouteReadyAt reports when a request with this method to u will be sent
// again: zero when it would be at once, a time when its path or route is
// paused, and ok false when the path was given up on (it alone refused,
// each time for long).
func (c *Client) RouteReadyAt(method string, u *url.URL) (at time.Time, ok bool) {
	t := &c.throttle
	key := pathKey(&http.Request{Method: method, URL: u})
	if c.slow.gaveUp(key) {
		return time.Time{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.paths[key]
	if fp := t.paths[familyKey(t.familyOf(key))]; fp != nil {
		p = fp
	}
	if p == nil {
		if time.Now().Before(t.until) {
			return t.until, true
		}
		return time.Time{}, true
	}
	if p.gaveUp {
		return time.Time{}, false
	}
	if time.Now().Before(p.until) {
		return p.until, true
	}
	return time.Time{}, true
}
