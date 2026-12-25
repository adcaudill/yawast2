package httpx

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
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
	// the next one is made, and brokenTrouble after one that found the
	// target failing in a new session too.
	brokenQuiet   = 2 * time.Second
	brokenTrouble = time.Minute
	// maxBroken bounds the broken sessions replaced in a scan.
	maxBroken = 20
	// maxBlameParams is the most parameters of a request tried alone.
	maxBlameParams = 12
)

type sentRequest struct {
	url    string
	header http.Header
	gen    int
}

type brokenState struct {
	okURL   map[string]string // by path: the address that answered first
	failing map[string]bool   // addresses failing since one last answered
	answers int
	recent  []sentRequest
	suspect []sentRequest              // recent, when the failures began
	next    time.Time                  // no check before
	gens    map[int]bool               // sessions that were broken
	blamed  map[string]map[string]bool // parameter: its values in addresses that answered
}

// paramName is a parameter's name as PHP and Rails take it: list[] is list.
func paramName(k string) string {
	name, _, _ := strings.Cut(k, "[")
	return name
}

// sending remembers a request about to be sent in the session.
func (gs *guardState) sending(req *http.Request, header http.Header, gen int) {
	if req.Method != http.MethodGet {
		return
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	b := &gs.broken
	b.recent = append(b.recent, sentRequest{req.URL.String(), header, gen})
	if n := len(b.recent) - brokenRecent; n > 0 {
		b.recent = slices.Delete(b.recent, 0, n)
	}
}

// poisons reports whether a request gives a parameter that broke a session
// another value than pages do.
func (gs *guardState) poisons(req *http.Request, body []byte) bool {
	gs.blameMu.RLock()
	defer gs.blameMu.RUnlock()
	if len(gs.broken.blamed) == 0 {
		return false
	}
	bad := func(q url.Values) bool {
		for k, vs := range q {
			ok, blamed := gs.broken.blamed[paramName(k)]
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
	if gen != gs.gen || ex.Request.Method != http.MethodGet {
		return false
	}
	key, status := ex.Request.URL.Path, ex.Response.StatusCode
	if status < 500 {
		if status >= 200 && status < 300 && !gs.loginPage(ex.Request.URL) {
			if b.okURL[key] == "" && len(b.okURL) < maxOKPaths {
				if b.okURL == nil {
					b.okURL = map[string]string{}
				}
				b.okURL[key] = ex.Request.URL.String()
			}
			clear(b.failing)
			b.answers = 0
		}
		return false
	}
	if b.okURL[key] == "" {
		return false
	}
	if b.answers == 0 {
		b.suspect = slices.Clone(b.recent)
	}
	if b.failing == nil {
		b.failing = map[string]bool{}
	}
	b.failing[key] = true
	b.answers++
	return (len(b.failing) >= brokenPaths || b.answers >= brokenAnswers) && time.Now().After(b.next) && gs.stats.Broken < maxBroken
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
	ctx = context.WithValue(ctx, guardCtxKey{}, true)
	probe := b.okURL[ex.Request.URL.Path]
	reset := func(d time.Duration) {
		clear(b.failing)
		b.answers = 0
		b.next = time.Now().Add(d)
	}
	if !c.failsIn(ctx, nil, probe) {
		reset(brokenQuiet)
		return false
	}
	s, err := gs.g.Restore(ctx)
	if err != nil || s == nil || c.failsIn(ctx, s, probe) {
		reset(brokenTrouble) // the target's trouble, not the session's
		return false
	}
	gs.stats.Broken++
	if b.gens == nil {
		b.gens = map[int]bool{}
	}
	b.gens[gen] = true
	if name, used := c.blame(ctx, gs, s, probe, gen); used {
		if name != "" {
			gs.stats.BrokenBy = append(gs.stats.BrokenBy, name)
		}
		// Finding it broke that session too.
		if s, err = gs.g.Restore(ctx); err != nil || s == nil {
			gs.fail(ex.Request.URL.String(), "a request broke the session, and the sign-in failed")
			return false
		}
	}
	c.SetSession(s)
	gs.gen++
	gs.tokens.newSession(gs.gen)
	c.learnTokens(ctx, gs)
	b.recent = nil
	reset(0)
	return true
}

// failsIn reports whether an address fails with a server error in a
// session: s, or the scan's own.
func (c *Client) failsIn(ctx context.Context, s *Session, u string) bool {
	if s != nil {
		ctx = WithSession(ctx, s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	ex, err := c.Do(req)
	return err == nil && ex.Response.StatusCode >= 500
}

// blame sends the requests that came before the failures again, in s, until
// probe fails: used says one broke it, and name is the parameter that does
// so alone, if any does. Called with gs.mu held.
func (c *Client) blame(ctx context.Context, gs *guardState, s *Session, probe string, gen int) (name string, used bool) {
	again := func(s *Session, u string, h http.Header) bool {
		req, err := http.NewRequestWithContext(WithSession(ctx, s), http.MethodGet, u, nil)
		if err != nil {
			return false
		}
		req.Header = h.Clone()
		_, err = c.Do(req)
		return err == nil && c.failsIn(ctx, s, probe)
	}
	for _, r := range gs.broken.suspect {
		if r.gen != gen || ctx.Err() != nil || !again(s, r.url, r.header) {
			continue
		}
		u, err := url.Parse(r.url)
		if err != nil {
			return "", true
		}
		q := u.Query()
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, k)
		}
		sort.Strings(names)
		if len(names) > maxBlameParams {
			return "", true
		}
		fresh, err := gs.g.Restore(ctx)
		if err != nil || fresh == nil {
			return "", true
		}
		for _, k := range names {
			one := *u
			one.RawQuery = url.Values{k: q[k]}.Encode()
			if again(fresh, one.String(), r.header) {
				gs.blameOn(paramName(k))
				return paramName(k), true
			}
		}
		return "", true
	}
	return "", false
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
	gs.blameMu.Lock()
	defer gs.blameMu.Unlock()
	if gs.broken.blamed == nil {
		gs.broken.blamed = map[string]map[string]bool{}
	}
	gs.broken.blamed[name] = ok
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
