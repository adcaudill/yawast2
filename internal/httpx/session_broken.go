package httpx

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// A request can break the session it's sent in without ending it: an
// application that keeps a parameter's value in the session (OpenEMR's
// site) fails on every page from then on, for whatever is asked. A scan
// that goes on tests error pages.
//
// So where addresses that answered in the session fail with a server
// error one after another, one of them is asked for as it was when it
// answered, then again in a new session: failing only in the old one, that
// session was broken. The scan goes on in a new one, and the requests sent
// before the failures began are sent again, one at a time, to find the
// parameter that did it. Other values of that parameter than those pages
// link to are from then on sent without the session.

const (
	// brokenPaths and brokenAnswers are how many addresses, or answers,
	// fail in a row before the session is checked.
	brokenPaths   = 3
	brokenAnswers = 8
	// brokenRecent is how many of the last requests are kept to replay.
	brokenRecent = 40
	// brokenQuiet is how long after a check that found the session well
	// the next one is made; after one that found the target failing in a
	// new session too it's twice as long each time, up to brokenTrouble.
	brokenQuiet   = 2 * time.Second
	brokenTrouble = time.Minute
	// maxBroken bounds the broken sessions replaced in a scan.
	maxBroken = 20
	// maxBlameParams is the most parameters of a request tried alone.
	maxBlameParams = 64
	// maxFruitless is how many searches for the parameter may find none
	// before no more are made: the sessions end by themselves.
	maxFruitless = 8
	// maxBrokenForm is the largest form kept to replay, in bytes, and
	// brokenPages how many pages tell of a session a form broke.
	maxBrokenForm = 64 << 10
	brokenPages   = 3
)

type sentRequest struct {
	url    string
	header http.Header
	gen    int
	form   url.Values // a form's fields; nil for a page asked for
	// restore puts back the record it edits (WithRestore's), if any.
	restore any
}

type brokenState struct {
	// fruitless counts searches for the parameter that found none.
	fruitless int
	// troubles counts checks in a row that found the target failing in a
	// new session too.
	troubles int
	okURL    map[string]string     // by path: the address that answered first
	failing  map[string]int        // how often each address failed since it last answered
	okForm   map[string]url.Values // by path: the fields of the form that answered first
	pages    []string              // the last few pages (HTML) in okURL
	recent   []sentRequest
	suspect  []sentRequest // recent, when the failures began
	next     time.Time     // no check before
	gens     map[int]bool  // sessions that were broken
}

// blameState is the parameters that broke a session, each with its values
// in addresses that answered. A request being sent reads it.
type blameState struct {
	mu     sync.RWMutex
	params map[string]map[string]bool
}

// paramName is a parameter's name as PHP and Rails take it: list[] is list.
func paramName(k string) string {
	name, _, _ := strings.Cut(k, "[")
	return name
}

// formFields are the fields of a form a request posts, nil for any other.
func formFields(req *http.Request, body []byte) url.Values {
	if req.Method != http.MethodPost || len(body) == 0 || len(body) > maxBrokenForm ||
		!strings.HasPrefix(req.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return nil
	}
	q, _ := url.ParseQuery(string(body))
	return q
}

// sending remembers a request about to be sent in the session.
func (gs *guardState) sending(req *http.Request, header http.Header, body []byte, gen int) {
	form := formFields(req, body)
	if req.Method != http.MethodGet && form == nil {
		return
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	b := &gs.broken
	b.recent = append(b.recent, sentRequest{req.URL.String(), header, gen, form, req.Context().Value(restoreKey{})})
	if n := len(b.recent) - brokenRecent; n > 0 {
		b.recent = slices.Delete(b.recent, 0, n)
	}
}

// poisons reports whether a request gives a parameter that broke a session
// another value than pages do.
func (gs *guardState) poisons(req *http.Request, body []byte) bool {
	gs.blame.mu.RLock()
	defer gs.blame.mu.RUnlock()
	if len(gs.blame.params) == 0 {
		return false
	}
	bad := func(q url.Values) bool {
		for k, vs := range q {
			ok, blamed := gs.blame.params[paramName(k)]
			if blamed && (k != paramName(k) || slices.ContainsFunc(vs, func(v string) bool { return !ok[v] }) || len(vs) > 1) {
				return true
			}
		}
		return false
	}
	if bad(req.URL.Query()) {
		return true
	}
	if strings.HasPrefix(req.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		q, _ := url.ParseQuery(string(body))
		return bad(q)
	}
	return false
}

// answered notes an answer in the session, and reports whether enough have
// failed in a row to check it. Called with gs.mu held.
func (gs *guardState) answered(ex *Exchange, gen int) bool {
	b := &gs.broken
	form := formFields(ex.Request, ex.RequestBody)
	if gen != gs.gen || ex.Request.Method != http.MethodGet && form == nil {
		return false
	}
	key, status := ex.Request.URL.Path, ex.Response.StatusCode
	if status < 500 {
		if status >= 200 && status < 300 && !gs.loginPage(ex.Request.URL) {
			if form != nil {
				if b.okForm[key] == nil && len(b.okForm) < maxOKPaths {
					if b.okForm == nil {
						b.okForm = map[string]url.Values{}
					}
					b.okForm[key] = form
				}
			} else if b.okURL[key] == "" && len(b.okURL) < maxOKPaths {
				if b.okURL == nil {
					b.okURL = map[string]string{}
				}
				b.okURL[key] = ex.Request.URL.String()
				if strings.Contains(ex.Response.Header.Get("Content-Type"), "html") {
					b.pages = append(b.pages, b.okURL[key])
					b.pages = b.pages[max(0, len(b.pages)-brokenPages):]
				}
			}
			// Only the address itself: others may not need the session
			// (a script's file).
			delete(b.failing, key)
		}
		return false
	}
	if b.okURL[key] == "" && b.okForm[key] == nil {
		return false
	}
	if len(b.failing) == 0 {
		b.suspect = slices.Clone(b.recent)
	}
	if b.failing == nil {
		b.failing = map[string]int{}
	}
	b.failing[key]++
	return (len(b.failing) >= brokenPaths || b.failing[key] >= brokenAnswers) && time.Now().After(b.next) && gs.stats.Broken < maxBroken
}

// checkBroken finds whether the session was broken, replaces it if so, and
// reports whether the request that showed it should be sent again.
func (c *Client) checkBroken(ctx context.Context, gs *guardState, ex *Exchange, gen int) bool {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if gs.disabled {
		return false
	}
	if gs.gen != gen {
		return gs.broken.gens[gen]
	}
	b := &gs.broken
	if time.Now().Before(b.next) {
		return false
	}
	ctx = guardCtx(ctx)
	// One address says little by itself (it may fail now and then, or
	// answer without the session): several are asked for.
	probes := []string{b.okURL[ex.Request.URL.Path]}
	for _, k := range slices.Sorted(maps.Keys(b.failing)) {
		if len(probes) <= brokenPages {
			probes = append(probes, b.okURL[k])
		}
	}
	probes = append(probes, b.pages...)
	slices.Sort(probes)
	probes = slices.DeleteFunc(slices.Compact(probes), func(u string) bool { return u == "" })
	reset := func(d time.Duration) {
		clear(b.failing)
		b.next = time.Now().Add(d)
	}
	probes = slices.DeleteFunc(probes, func(u string) bool { return !c.failsIn(ctx, nil, u) })
	if len(probes) == 0 {
		reset(brokenQuiet)
		return false
	}
	s, err := gs.g.Restore(ctx)
	i := -1
	if err == nil && s != nil {
		i = slices.IndexFunc(probes, func(u string) bool { return !c.failsIn(ctx, s, u) })
	}
	if i < 0 {
		// The target's trouble, not the session's.
		b.troubles++
		reset(min(brokenTrouble, brokenQuiet<<min(b.troubles, 10)))
		return false
	}
	probe := probes[i]
	b.troubles = 0
	gs.stats.Broken++
	if b.gens == nil {
		b.gens = map[int]bool{}
	}
	b.gens[gen] = true
	if s = c.traced(ctx, gs, s, b.suspect, probe, gen); s == nil {
		return gs.fail(ex.Request.URL.String(), "a request broke the session, and the sign-in failed")
	}
	c.setSessionOf(ctx, s)
	gs.gen++
	gs.tokens.newSession(gs.gen)
	c.learnTokens(ctx, gs)
	b.recent = nil
	reset(0)
	return true
}

// traced looks for the parameter that broke or ended a session, in s, a
// new one, and returns the session to go on in: s, or where that was used
// up, another; nil when signing in failed. Called with gs.mu held.
func (c *Client) traced(ctx context.Context, gs *guardState, s *Session, suspect []sentRequest, probe string, gen int) *Session {
	if gs.broken.fruitless >= maxFruitless || probe == "" {
		return s
	}
	edited := map[string]func(context.Context){} // by form: what puts back the last edit sent again
	name, used := c.blame(ctx, gs, s, suspect, probe, gen, edited)
	if name != "" {
		gs.stats.BrokenBy = append(gs.stats.BrokenBy, name)
	} else {
		gs.broken.fruitless++
	}
	if !used {
		return s
	}
	again, err := gs.g.Restore(ctx)
	if err != nil {
		return nil
	}
	// Only now, in a session that works: put back sooner, an edit might
	// mend the session it broke, and not be found.
	for _, form := range slices.Sorted(maps.Keys(edited)) {
		edited[form](WithSession(ctx, again))
	}
	return again
}

// failsIn reports whether an address that answered fails in a session (s,
// or the scan's own): a server error, or sent to sign in.
func (c *Client) failsIn(ctx context.Context, s *Session, u string) bool {
	if s != nil {
		ctx = WithSession(ctx, s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil) //nolint:gosec // an address of the target's that answered before
	if err != nil {
		return false
	}
	ex, err := c.Do(req)
	if err != nil {
		return false
	}
	gs := c.guardOf(ctx)
	return ex.Response.StatusCode >= 500 || ex.Response.StatusCode == http.StatusUnauthorized || gs != nil && gs.toLogin(ex)
}

// blame sends the requests that came before the failures again, in s, the
// last first, until probe fails: used says one broke it, and name is the
// parameter that does so alone, if any does. Called with gs.mu held.
func (c *Client) blame(ctx context.Context, gs *guardState, s *Session, suspect []sentRequest, probe string, gen int, edited map[string]func(context.Context)) (name string, used bool) {
	again := func(s *Session, r sentRequest) bool {
		method, body := http.MethodGet, io.Reader(nil)
		if r.form != nil {
			method, body = http.MethodPost, strings.NewReader(r.form.Encode())
		}
		req, err := http.NewRequestWithContext(WithSession(ctx, s), method, r.url, body)
		if err != nil {
			return false
		}
		req.Header = r.header.Clone()
		ex, err := c.Do(req)
		if err == nil && r.restore != nil && r.form != nil {
			edited[r.url] = func(ctx context.Context) { c.restore(context.WithValue(ctx, restoreKey{}, r.restore), ex) }
		}
		return err == nil && c.failsIn(ctx, s, probe)
	}
	for _, r := range slices.Backward(suspect) {
		if r.gen != gen || ctx.Err() != nil || !again(s, r) {
			continue
		}
		u, err := url.Parse(r.url)
		if err != nil {
			return "", true
		}
		// Each parameter that isn't as in the form that answered first is
		// tried with the others as they were there, or, of an address, alone.
		var names []string
		var tries []sentRequest
		clean := gs.broken.okForm[u.Path]
		for _, k := range slices.Sorted(maps.Keys(r.form)) {
			if slices.Equal(clean[k], r.form[k]) {
				continue
			}
			one := r
			one.form = maps.Clone(clean)
			if one.form == nil {
				one.form = url.Values{}
			}
			one.form[k] = r.form[k]
			names, tries = append(names, k), append(tries, one)
		}
		q := u.Query()
		for _, k := range slices.Sorted(maps.Keys(q)) {
			alone, one := *u, r
			alone.RawQuery = url.Values{k: q[k]}.Encode()
			one.url, one.form = alone.String(), nil
			names, tries = append(names, k), append(tries, one)
		}
		if len(names) > maxBlameParams {
			return "", true
		}
		fresh, err := gs.g.Restore(ctx)
		if err != nil || fresh == nil {
			return "", true
		}
		for i, one := range tries {
			// Twice: the first may only end the session, and the second be
			// kept in the empty one (OpenEMR's site).
			for range 2 {
				if !again(fresh, one) {
					continue
				}
				if !c.breaks(ctx, gs, one, again, probe) {
					return "", true
				}
				gs.blameOn(paramName(names[i]))
				return paramName(names[i]), true
			}
		}
		return "", true
	}
	return "", false
}

// breaks confirms that a request breaks a session: by itself in a new one,
// where as many requests for a page that answered leave another well. A
// token good for a few requests, or minutes, ends whatever is sent, and a
// parameter blamed for it would go untested in the session.
func (c *Client) breaks(ctx context.Context, gs *guardState, r sentRequest, again func(*Session, sentRequest) bool, probe string) bool {
	s, err := gs.g.Restore(ctx)
	if err != nil || s == nil || c.failsIn(ctx, s, probe) {
		return false
	}
	broke := again(s, r)
	if !broke {
		broke = again(s, r)
	}
	if !broke {
		return false
	}
	if s, err = gs.g.Restore(ctx); err != nil || s == nil {
		return false
	}
	for range 6 { // more than were sent in the other
		if c.failsIn(ctx, s, probe) {
			return false
		}
	}
	return true
}

// blameOn has other values of a parameter than pages give it sent without
// the session from here on.
func (gs *guardState) blameOn(name string) {
	ok := map[string]bool{}
	for _, a := range gs.broken.okURL {
		if u, err := url.Parse(a); err == nil {
			for _, v := range u.Query()[name] {
				ok[v] = true
			}
		}
	}
	for _, f := range gs.broken.okForm {
		for _, v := range f[name] {
			ok[v] = true
		}
	}
	gs.blame.mu.Lock()
	defer gs.blame.mu.Unlock()
	if gs.blame.params == nil {
		gs.blame.params = map[string]map[string]bool{}
	}
	gs.blame.params[name] = ok
}

// withoutCookies is a Cookie header without the named cookies.
func withoutCookies(header string, names []string) string {
	var kept []string
	for _, part := range strings.Split(header, ";") {
		n, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		if n != "" && !slices.Contains(names, n) {
			kept = append(kept, strings.TrimSpace(part))
		}
	}
	return strings.Join(kept, "; ")
}
