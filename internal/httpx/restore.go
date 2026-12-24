package httpx

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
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

func (c *Client) restoreAfter(ctx context.Context, ex *Exchange) {
	build, ok := ctx.Value(restoreKey{}).(func(context.Context) (*http.Request, error))
	if !ok || build == nil || ctx.Value(restoringKey{}) != nil {
		return
	}
	if st := ex.Response.StatusCode; st >= 400 && st < 500 {
		return
	}
	req, err := build(context.WithValue(ctx, restoringKey{}, true))
	if err != nil {
		return
	}
	back, err := c.Do(req)
	if err != nil {
		c.unrestored.add(ctx, ex.Request)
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
	if err != nil || back.Response.StatusCode >= 400 {
		c.unrestored.add(ctx, ex.Request)
		return
	}
	c.unrestored.remove(ex.Request)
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
}

func (r *unrestored) add(ctx context.Context, req *http.Request) {
	if ctx.Err() != nil {
		return // the scan was stopped
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by == nil {
		r.by = map[string]string{}
	}
	r.by[req.Method+" "+req.URL.Path] = CheckOf(ctx)
}

func (r *unrestored) remove(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.by, req.Method+" "+req.URL.Path)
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
