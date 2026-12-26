package httpx

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// A request that edits a record (a payload in a profile's or settings'
// form) can carry how to put the record back: the client sends that once
// the request is answered, unless the site refused it (a 4xx: nothing was
// stored). A server error may come after the value was stored.
//
// A payload in the field a record's address is made of (BookStack's page
// names) moves the record: its old address then answers 404, to the request
// that would put it back, and to every payload sent to it after. The answer
// to the edit leads to the new one, where it's put back.

type restoreKey struct{}

type restoringKey struct{}

// WithRestore returns ctx carrying build, which makes the request that puts
// back what a request sent with ctx changes.
func WithRestore(ctx context.Context, build func(context.Context) (*http.Request, error)) context.Context {
	return context.WithValue(ctx, restoreKey{}, build)
}

// Tests of one input follow each other, each sending the whole form: the
// next one's value replaces the last one's, so the record need only be put
// back after them all (DeferRestore). It's put back before then where
// what's stored could change an answer: before a value that's there already,
// or the record's own, is sent (a site may answer that nothing changed),
// and at once after a server error, and when the value moved the record.

type editValueKey struct{}

type editsKey struct{}

type editValue struct {
	value string
	own   bool // the record's own value
}

// WithEditValue returns ctx carrying the value a request to an edit form
// tests, and whether it's the record's own.
func WithEditValue(ctx context.Context, value string, own bool) context.Context {
	return context.WithValue(ctx, editValueKey{}, editValue{value, own})
}

// edits holds the edit not put back yet, of the tests of one input.
type edits struct {
	mu   sync.Mutex
	last *edit
}

type edit struct {
	ctx   context.Context
	ex    *Exchange
	value string
}

func (e *edits) take() *edit {
	e.mu.Lock()
	defer e.mu.Unlock()
	last := e.last
	e.last = nil
	return last
}

// restoreGrace bounds putting a record back once the scan is stopped.
const restoreGrace = 20 * time.Second

// DeferRestore returns ctx for the tests of one input, whose record is put
// back once, when the function it returns is called: after the last test,
// however they ended.
func (c *Client) DeferRestore(ctx context.Context) (context.Context, func()) {
	e := &edits{}
	return context.WithValue(ctx, editsKey{}, e), func() {
		if last := e.take(); last != nil {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(last.ctx), restoreGrace)
			defer cancel()
			c.restore(rctx, last.ex)
		}
	}
}

// restoreFirst puts back the last edit before req, where req isn't another
// value for the same input.
func (c *Client) restoreFirst(req *http.Request) {
	ctx := req.Context()
	e, _ := ctx.Value(editsKey{}).(*edits)
	if e == nil || ctx.Value(restoreKey{}) == nil || ctx.Value(restoringKey{}) != nil {
		return
	}
	v, known := ctx.Value(editValueKey{}).(editValue)
	e.mu.Lock()
	last := e.last
	if last != nil && known && !v.own && v.value != last.value && pointOf(ctx) == pointOf(last.ctx) &&
		req.Method == last.ex.Request.Method && req.URL.String() == last.ex.Request.URL.String() {
		last = nil // replaced by this one
	} else {
		e.last = nil
	}
	e.mu.Unlock()
	if last != nil {
		c.restore(last.ctx, last.ex)
	}
}

// restoreAfter puts back what a request answered with ex changed, now or,
// with DeferRestore, after the tests that follow it.
func (c *Client) restoreAfter(ctx context.Context, ex *Exchange) {
	if ctx.Value(restoreKey{}) == nil || ctx.Value(restoringKey{}) != nil {
		return
	}
	st := ex.Response.StatusCode
	if st >= 400 && st < 500 {
		return
	}
	if e, _ := ctx.Value(editsKey{}).(*edits); e != nil {
		v, known := ctx.Value(editValueKey{}).(editValue)
		if known && st < 400 && MovedTo(ex) == nil {
			e.mu.Lock()
			e.last = &edit{ctx: ctx, ex: ex, value: v.value}
			e.mu.Unlock()
			return
		}
		e.take()
	}
	c.restore(ctx, ex)
}

// restore puts back what the request answered with ex, sent with ctx,
// changed.
func (c *Client) restore(ctx context.Context, ex *Exchange) {
	build, ok := ctx.Value(restoreKey{}).(func(context.Context) (*http.Request, error))
	if !ok || build == nil {
		return
	}
	req, err := build(context.WithValue(ctx, restoringKey{}, true))
	if err != nil {
		return
	}
	back, err := c.Do(req)
	if err != nil {
		c.unrestored.add(ctx, ex)
		return
	}
	if st := back.Response.StatusCode; st == http.StatusNotFound || st == http.StatusGone || st == http.StatusMethodNotAllowed {
		if to := MovedTo(ex); to != nil {
			if req, err = build(context.WithValue(ctx, restoringKey{}, true)); err != nil {
				return
			}
			req.URL, req.Host = to, ""
			if back, err = c.Do(req); err == nil && back.Response.StatusCode < 400 {
				// An edit, proven: not a record made with each new address.
				c.budget.edits(ex.Request.Method, ex.Request.URL.Path)
			}
		}
	}
	if err != nil || back.Response.StatusCode >= 400 || refused(back, ex) {
		c.unrestored.add(ctx, ex)
		return
	}
	if kept(ctx, back) {
		c.unrestored.add(ctx, ex)
		c.unrestored.keep(ex)
		return
	}
	c.unrestored.remove(ex.Request, back.Response.StatusCode >= 300)
}

// refusalPage is what a short page says that turns a request down with a 200
// (Dolibarr's "Access refused by CSRF protection").
var refusalPage = regexp.MustCompile(`(?i)csrf|cross-site request|forgery|access (?:refused|denied)|invalid (?:security )?token|not (?:allowed|authori[sz]ed)`)

// refused reports whether a site turned down the request that puts a record
// back, having taken the edit.
func refused(back, edit *Exchange) bool {
	// The edit led on, and the put-back shows a page: the form again, with
	// what's wrong with it (NetBox).
	if edit.Response.StatusCode >= 300 && edit.Response.StatusCode < 400 && back.Response.StatusCode == http.StatusOK {
		return true
	}
	return len(back.Body) < 2048 && refusalPage.Match(back.Body) && !refusalPage.Match(edit.Body)
}

// marker begins a value the scan sent, letters and digits of its own making.
var marker = regexp.MustCompile(`^yw[a-z0-9]{6,}`)

// kept reports whether the page that answers a put-back still shows the
// value tested: some sites take a new value for a field but not an empty one
// (Dolibarr's payment number).
func kept(ctx context.Context, back *Exchange) bool {
	v, _ := ctx.Value(editValueKey{}).(editValue)
	m := marker.FindString(v.value)
	return m != "" && bytes.Contains(back.Body, []byte(m))
}

// MovedTo is where the answer to an edit says its record is now: an
// address like the one it was sent to, but for one segment. nil when it
// leads anywhere else (a list, the site's home, another site).
func MovedTo(ex *Exchange) *url.URL {
	loc := ex.Response.Header.Get("Location")
	if loc == "" || ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 {
		return nil
	}
	from := ex.Request.URL
	to, err := from.Parse(loc)
	if err != nil || to.Scheme != from.Scheme || !strings.EqualFold(to.Host, from.Host) {
		return nil
	}
	a, b := strings.Split(from.EscapedPath(), "/"), strings.Split(to.EscapedPath(), "/")
	if len(a) != len(b) {
		return nil
	}
	differ := 0
	for i := range a {
		if a[i] != b[i] {
			differ++
			if b[i] == "" {
				return nil
			}
		}
	}
	// The site's own top level (/profile to /home) names pages, not records.
	if differ != 1 || len(a) < 3 {
		return nil
	}
	u := *from
	u.Path, u.RawPath = to.Path, to.RawPath
	return &u
}

// unrestored are the edited records that couldn't be put back: requests by
// method and path, with the check that sent the last.
type unrestored struct {
	mu sync.Mutex
	by map[string]string
	// led are those whose form leads on once it's saved (a redirect): one
	// that shows a page instead hasn't been.
	led map[string]bool
	// stays are those that keep a field's value whatever is sent since:
	// putting back another field doesn't undo it.
	stays map[string]bool
}

func (r *unrestored) keep(ex *Exchange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stays == nil {
		r.stays = map[string]bool{}
	}
	r.stays[ex.Request.Method+" "+ex.Request.URL.Path] = true
}

func (r *unrestored) add(ctx context.Context, ex *Exchange) {
	if ctx.Err() != nil {
		return // the scan was stopped
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by == nil {
		r.by, r.led = map[string]string{}, map[string]bool{}
	}
	k := ex.Request.Method + " " + ex.Request.URL.Path
	r.by[k] = CheckOf(ctx)
	r.led[k] = r.led[k] || (ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400)
}

func (r *unrestored) remove(req *http.Request, led bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := req.Method + " " + req.URL.Path
	if r.stays[k] || (r.led[k] && !led) {
		return
	}
	delete(r.by, k)
	delete(r.led, k)
}

// Unrestored lists, for each check, the edit forms (method and path) whose
// record it changed and couldn't put back.
func (c *Client) Unrestored() map[string][]string {
	c.unrestored.mu.Lock()
	defer c.unrestored.mu.Unlock()
	out := map[string][]string{}
	for form, check := range c.unrestored.by {
		out[check] = append(out[check], form)
	}
	for _, forms := range out {
		sort.Strings(forms)
	}
	return out
}
