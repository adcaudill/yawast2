package httpx

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// ErrThrottled is returned for a request the target still refused as too
// many (429) after the client slowed down and asked again: a check gets no
// answer, rather than the target's "Too Many Requests" page to compare
// with its payloads' answers.
var ErrThrottled = errors.New("the target refused the request as one too many, after waiting and retrying")

var (
	// throttleRetries is how many times a request refused as too many is
	// sent again, after the pause, with the rate already as low as it
	// goes or unchanged: a refusal that lowered the rate (the client still
	// learning the target's limit, from a fast start) doesn't count.
	// maxThrottleTries bounds the tries in all.
	throttleRetries  = 4
	maxThrottleTries = 12
	// defaultPause is the wait after a refusal without a Retry-After,
	// doubled each time in a row.
	defaultPause = 2 * time.Second
	// maxPause bounds a pause, however long Retry-After asks for.
	maxPause = 2 * time.Minute
	// minRate is the slowest the client goes, in requests a second.
	minRate = 0.2
	// recoverEvery is how long the rate holds, answered and not refused,
	// before it rises again by a quarter.
	recoverEvery = 10 * time.Second
	// rateWindow is how many recent sends the rate in effect is measured
	// over, when the first refusal comes.
	rateWindow = 64
)

// throttle slows the client to what the target accepts. A target that
// refuses requests as too many (429, or 503 with Retry-After: Rack::Attack,
// nginx's limit_req, an API gateway) answers nothing else until the scan
// slows down, and a scan that keeps going sends its payloads to that
// refusal: Password Pusher's 120 requests a minute refused 8,757 of
// 11,252. On a refusal, every request waits out the pause the target asks
// for (Retry-After, or a backoff), the rate drops to half of what it was,
// and the refused request is sent again; answers that aren't refused raise
// the rate slowly back.
type throttle struct {
	mu         sync.Mutex
	until      time.Time     // no request is sent before this
	limiter    *rate.Limiter // the rate the target accepts, once it refused one
	cap        rate.Limit    // the user's limit, if any
	pause      time.Duration // the last pause without Retry-After
	sent       []time.Time   // recent sends, for the rate in effect
	next       int
	refused    atomic.Int64 // answers refused as too many
	gaveUp     atomic.Int64 // requests still refused after the retries
	slowest    rate.Limit
	firstHit   time.Time
	lastCut    time.Time // when the rate last dropped
	lastChange time.Time // when the rate last dropped or rose
	cuts       int
}

// Throttling says how the target's limit on requests slowed the scan.
type Throttling struct {
	Refused int64     // answers refused as too many (each retried)
	GaveUp  int64     // requests that got no other answer
	Since   time.Time // the first refusal
	Slowest float64   // the lowest rate, in requests a second
	Rate    float64   // the rate at the end
}

// Throttled returns how the target's limit on requests slowed the scan, and
// whether it ever refused one.
func (c *Client) Throttled() (Throttling, bool) {
	t := &c.throttle
	if t.refused.Load() == 0 {
		return Throttling{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := Throttling{Refused: t.refused.Load(), GaveUp: t.gaveUp.Load(), Since: t.firstHit, Slowest: float64(t.slowest)}
	if t.limiter != nil {
		out.Rate = float64(t.limiter.Limit())
	}
	return out, true
}

// wait holds a request until the pause is over and the rate allows it.
func (t *throttle) wait(ctx context.Context) error {
	// The pause is checked again after the rate's wait: a pause that began
	// while a request waited its turn holds it too (requests queued for
	// the rate, released into a pause, were all refused, and each dropped
	// the rate again).
	for {
		t.mu.Lock()
		d := time.Until(t.until)
		l := t.limiter
		t.mu.Unlock()
		if d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if l != nil {
			if err := l.Wait(ctx); err != nil {
				return err
			}
		}
		t.mu.Lock()
		paused := time.Now().Before(t.until)
		t.mu.Unlock()
		if !paused {
			break
		}
	}
	t.mu.Lock()
	if len(t.sent) < rateWindow {
		t.sent = append(t.sent, time.Now())
	} else {
		t.sent[t.next] = time.Now()
		t.next = (t.next + 1) % rateWindow
	}
	t.mu.Unlock()
	return nil
}

// refusedAsTooMany reports whether resp refuses the request as one too
// many: a 429, or a 503 that says when to come back.
func refusedAsTooMany(resp *http.Response) bool {
	return resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "")
}

// retryAfter parses a Retry-After header: seconds, or an HTTP date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(0, at.Sub(now)), true
	}
	return 0, false
}

// hit records a refusal of a request sent at sent: every request pauses as
// long as the target asks (or a backoff), and the rate drops to half of the
// rate in effect. A request sent before the rate last dropped was sent at
// the old rate: its refusal extends the pause, but doesn't drop the rate
// again (a burst of requests in flight, all refused, would take it to the
// floor at once).
//
// cut reports whether the rate dropped: a refusal that teaches the client
// a lower rate isn't held against the request (see throttleRetries).
func (t *throttle) hit(resp *http.Response, sent time.Time) (did string, cut bool) {
	t.refused.Add(1)
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstHit.IsZero() {
		t.firstHit = now
	}
	d, ok := retryAfter(resp.Header.Get("Retry-After"), now)
	if !ok {
		if t.pause == 0 {
			t.pause = defaultPause
		} else {
			t.pause = min(2*t.pause, maxPause)
		}
		d = t.pause
	}
	d = min(max(d, 500*time.Millisecond), maxPause)
	if until := now.Add(d); until.After(t.until) {
		t.until = until
	}
	did = "pause " + time.Until(t.until).Round(100*time.Millisecond).String()
	if !t.lastCut.IsZero() && sent.Before(t.lastCut) {
		return did + "; sent before the last cut, rate kept", false
	}
	// The rate rises again only after it held recoverEvery past the pause.
	t.lastCut, t.lastChange = now, t.until
	t.cuts++
	var r, was rate.Limit
	if t.limiter != nil {
		was = t.limiter.Limit()
		r = was / 2
	} else {
		was = rate.Inf
		r = t.observedRate(now) / 2
	}
	r = max(r, rate.Limit(minRate))
	cut = r < was
	if t.limiter == nil {
		t.limiter = rate.NewLimiter(r, 1)
	} else {
		t.limiter.SetLimit(r)
	}
	if t.slowest == 0 || r < t.slowest {
		t.slowest = r
	}
	return did + "; rate " + strconv.FormatFloat(float64(r), 'f', 2, 64) + "/s", cut
}

// observedRate is the rate of the recent sends, in requests a second.
func (t *throttle) observedRate(now time.Time) rate.Limit {
	if len(t.sent) < 2 {
		return rate.Limit(1)
	}
	oldest := now
	for _, s := range t.sent {
		if s.Before(oldest) {
			oldest = s
		}
	}
	span := now.Sub(oldest).Seconds()
	if span <= 0 {
		return rate.Limit(len(t.sent))
	}
	return rate.Limit(float64(len(t.sent)) / span)
}

// answered records an answer not refused: a run of them raises the rate
// by a quarter, up to the user's limit.
func (t *throttle) answered() {
	if t.refused.Load() == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.limiter == nil || time.Since(t.lastChange) < recoverEvery {
		return
	}
	t.lastChange = time.Now()
	r := t.limiter.Limit() * 1.25
	if t.cap > 0 {
		r = min(r, t.cap)
	}
	t.limiter.SetLimit(r)
	t.pause = 0
}
