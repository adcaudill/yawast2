package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A request's context names the check that made it (WithCheck) and, for an
// injection test, the input it tests (WithPoint): the trace (--trace) and
// the progress log say which check sent what.

type checkCtxKey struct{}
type pointCtxKey struct{}

// WithCheck marks ctx as a check's: its requests are attributed to id.
func WithCheck(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, checkCtxKey{}, id)
}

// CheckOf returns the check ctx is marked for, or "".
func CheckOf(ctx context.Context) string {
	id, _ := ctx.Value(checkCtxKey{}).(string)
	return id
}

// WithPoint marks ctx as an injection test's of an input (such as
// "query:id").
func WithPoint(ctx context.Context, point string) context.Context {
	return context.WithValue(ctx, pointCtxKey{}, point)
}

func pointOf(ctx context.Context) string {
	p, _ := ctx.Value(pointCtxKey{}).(string)
	return p
}

// TraceEntry is one request in the trace: sent, or held (not sent, and
// why).
type TraceEntry struct {
	Time       time.Time `json:"time"`
	Check      string    `json:"check,omitempty"`
	Point      string    `json:"point,omitempty"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	Status     int       `json:"status,omitempty"`
	DurationMS int64     `json:"duration_ms"`
	Bytes      int       `json:"bytes,omitempty"`
	Error      string    `json:"error,omitempty"`
	Held       string    `json:"held,omitempty"`
	Guard      bool      `json:"session_guard,omitempty"` // the session guard's own (a check, a retry)
	Anonymous  bool      `json:"anonymous,omitempty"`     // sent without the scan's session
	// Throttled is set on a try the target refused as one too many (it
	// was sent again): the pause it caused, and the rate after it.
	Throttled string `json:"throttled,omitempty"`
}

// tracer writes TraceEntry lines and counts each check's requests sent.
type tracer struct {
	mu  sync.Mutex
	enc *json.Encoder

	countsMu sync.Mutex
	counts   map[string]*atomic.Int64
}

// heldReason names why a request wasn't sent, or "".
func heldReason(err error) string {
	switch {
	case errors.Is(err, ErrOutOfScope):
		return "out of scope"
	case errors.Is(err, ErrSignsOut):
		return "would sign out"
	case errors.Is(err, ErrHarmful):
		return "looks destructive"
	case errors.Is(err, ErrTargetDown):
		return "target down"
	case errors.Is(err, ErrConsumedByViewing):
		return "used up by viewing"
	case errors.Is(err, ErrCreationBudget):
		return "creation budget spent"
	}
	return ""
}

// record traces a request's outcome, and counts it for its check when it
// was sent.
func (c *Client) record(req *http.Request, ex *Exchange, err error, start time.Time) {
	ctx := req.Context()
	held := heldReason(err)
	check := CheckOf(ctx)
	if held == "" {
		c.tr.count(check)
	}
	if c.tr.enc == nil {
		return
	}
	e := TraceEntry{Time: start.UTC(), Check: check, Point: pointOf(ctx), Method: req.Method, Held: held,
		DurationMS: time.Since(start).Milliseconds(), Guard: ctx.Value(guardCtxKey{}) != nil,
		Anonymous: ctx.Value(anonymousCtxKey{}) != nil}
	secrets := slices.Clone(c.secrets)
	if s := c.session.Load(); s != nil {
		secrets = append(secrets, s.Secrets...)
	}
	e.URL = redactWith(secrets, ShownURL(req.URL))
	if ex != nil {
		e.Status, e.Bytes = ex.Response.StatusCode, len(ex.Body)
		e.DurationMS = ex.Duration.Milliseconds() // not the waits before it was sent
	}
	if err != nil && held == "" {
		e.Error = redactWith(secrets, err.Error())
	}
	c.tr.mu.Lock()
	_ = c.tr.enc.Encode(e)
	c.tr.mu.Unlock()
}

func (t *tracer) count(check string) {
	if check == "" {
		check = "(scan)"
	}
	t.countsMu.Lock()
	n, ok := t.counts[check]
	if !ok {
		if t.counts == nil {
			t.counts = map[string]*atomic.Int64{}
		}
		n = new(atomic.Int64)
		t.counts[check] = n
	}
	t.countsMu.Unlock()
	n.Add(1)
}

// CheckRequests returns how many requests each check has sent ("(scan)"
// for those no check made: signing in, recon).
func (c *Client) CheckRequests() map[string]int64 {
	c.tr.countsMu.Lock()
	defer c.tr.countsMu.Unlock()
	out := make(map[string]int64, len(c.tr.counts))
	for k, v := range maps.All(c.tr.counts) {
		out[k] = v.Load()
	}
	return out
}

// redactWith replaces secrets in s, longest first.
func redactWith(secrets []string, s string) string {
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

// traceTo makes the client write its trace to w.
func (t *tracer) traceTo(w io.Writer) {
	if w != nil {
		t.enc = json.NewEncoder(w)
	}
}

// recordRefusal traces a try the target refused as one too many, and what
// the client did about it.
func (c *Client) recordRefusal(req *http.Request, resp *http.Response, sent time.Time, did string) {
	if c.tr.enc == nil {
		return
	}
	ctx := req.Context()
	e := TraceEntry{Time: sent.UTC(), Check: CheckOf(ctx), Point: pointOf(ctx), Method: req.Method, Status: resp.StatusCode,
		DurationMS: time.Since(sent).Milliseconds(), Throttled: did, Guard: ctx.Value(guardCtxKey{}) != nil,
		Anonymous: ctx.Value(anonymousCtxKey{}) != nil}
	e.URL = redactWith(c.secrets, ShownURL(req.URL))
	c.tr.mu.Lock()
	_ = c.tr.enc.Encode(e)
	c.tr.mu.Unlock()
}
