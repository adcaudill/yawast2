package httpx

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// SessionGuard watches a signed-in scan for a lost session (expired, or
// ended by a request), signs in again, and retries the request that showed
// it. A response suggests the session is lost when:
//   - it matches LoggedOut (a pattern the user gives) in its body or
//     redirect;
//   - it clears a session cookie (an expired or empty Set-Cookie for one of
//     CookieNames); or
//   - it redirects to the sign-in page (LoginPath), or is a 401, for a
//     method and path that answered 2xx earlier in the session, or that
//     the caller knows answers in it (NeedsSession; not the
//     sign-in page itself, where a failed sign-in is a 401); or
//   - with CheckURL, it is a 401 anywhere but the sign-in page: a
//     single-page app's API paths answered the browser, not this client,
//     so none had answered 2xx here when its bearer token expired
//     (Directus's, every 15 minutes).
//
// With CheckURL, a suspicion is confirmed by requesting it: the session is
// lost when it redirects to the sign-in page, is a 401 or 403, matches
// LoggedOut, or (with LoggedIn) does not match LoggedIn. Results are cached
// briefly, so a burst of suspicious responses costs one check.
type SessionGuard struct {
	LoginPath   string
	CookieNames []string
	LoggedOut   *regexp.Regexp
	CheckURL    string
	LoggedIn    *regexp.Regexp
	// SignedOut reports whether an answer is what CheckURL gives without
	// a session, where that's neither a redirect nor a refusal (the
	// sign-in form in the page's place, or a message). Anywhere, such an
	// answer is a reason to check the session.
	SignedOut func(*Exchange) bool
	// Restore signs in again, returning the new session.
	Restore func(context.Context) (*Session, error)
	// Another signs in beside the session, leaving it as it is, for tests
	// to go on side by side (Client.Lane); nil when that isn't possible.
	// It needs CheckURL, which shows whether both work.
	Another func(context.Context) (*Session, error)
	// MaxRestores bounds the sign-ins in a minute (default 10): more says
	// signing in doesn't keep the session. A scan may sign in again any
	// number of times further apart (a token that expires every few
	// minutes).
	MaxRestores int
}

// SessionStats says what happened to the session.
type SessionStats struct {
	Lost, Restored int
	// Renewed counts sessions replaced before they expired (RenewAt).
	Renewed int
	// Broken counts sessions a request broke, with every page failing in
	// them, that were replaced; BrokenBy names the parameters that did it.
	Broken   int
	BrokenBy []string
	// Failed is set when the session was lost and could not be restored;
	// FailedAt is the URL that showed it.
	Failed   bool
	FailedAt string
	Err      string
}

type guardState struct {
	g        *SessionGuard
	mu       sync.Mutex
	okPaths  map[string]bool
	gen      int // incremented by each sign-in
	stats    SessionStats
	checked  time.Time // the last CheckURL confirmation that the session was fine
	disabled bool
	restored []time.Time // when the session was restored, within the last minute
	// renewFailed is when renewing the session last failed: the next try
	// waits a while, and the session in hand serves until then.
	renewFailed time.Time
	// tokens are the anti-forgery tokens pages served, by session.
	tokens formTokens
	// broken is what tells a session a request broke (session_broken.go),
	// and blame the parameters that did, whichever of the scan's sessions.
	broken brokenState
	blame  *blameState
	// lane is the lane this guards; nil for the scan's own session.
	lane *lane
}

// maxOKPaths bounds the paths remembered as answering in the session.
const maxOKPaths = 20000

// checkCacheFor is how long a CheckURL result saying the session is fine
// stands.
const checkCacheFor = 5 * time.Second

type guardCtxKey struct{}

// SetSessionGuard installs g for the current session.
func (c *Client) SetSessionGuard(g *SessionGuard) {
	if g.MaxRestores == 0 {
		g.MaxRestores = 10
	}
	c.guardMu.Lock()
	c.guard = &guardState{g: g, okPaths: map[string]bool{}, blame: &blameState{}}
	c.guardMu.Unlock()
}

// SessionStats returns what happened to the session, and whether a guard
// was installed.
func (c *Client) SessionStats() (SessionStats, bool) {
	c.guardMu.Lock()
	gs := c.guard
	c.guardMu.Unlock()
	if gs == nil {
		return SessionStats{}, false
	}
	gs.mu.Lock()
	st := gs.stats
	st.BrokenBy = slices.Clone(st.BrokenBy)
	gs.mu.Unlock()
	c.lanes.mu.Lock()
	all := slices.Clone(c.lanes.all)
	c.lanes.mu.Unlock()
	for _, l := range all {
		l.guard.mu.Lock()
		o := l.guard.stats
		st.Lost, st.Restored, st.Broken = st.Lost+o.Lost, st.Restored+o.Restored, st.Broken+o.Broken
		for _, p := range o.BrokenBy {
			if !slices.Contains(st.BrokenBy, p) {
				st.BrokenBy = append(st.BrokenBy, p)
			}
		}
		l.guard.mu.Unlock()
	}
	return st, true
}

func (c *Client) guardState() *guardState {
	c.guardMu.Lock()
	defer c.guardMu.Unlock()
	return c.guard
}

// observe records a response sent with session generation gen, and reports
// whether the request should be sent again: the session was lost and has
// been restored.
func (c *Client) observe(ctx context.Context, ex *Exchange, gen int) bool {
	gs := c.guardOf(ctx)
	if gs == nil || ctx.Value(guardCtxKey{}) != nil {
		return false
	}
	key := ex.Request.Method + " " + ex.Request.URL.Path // a POST failing where a GET worked says nothing
	status := ex.Response.StatusCode
	gs.mu.Lock()
	if gs.disabled {
		gs.mu.Unlock()
		return false
	}
	suspect, ended, weak := gs.suspect(ex)
	failing := gs.answered(ex, gen) || status >= 500 && gs.broken.gens[gen]
	if !suspect && status >= 200 && status < 300 && !gs.loginPage(ex.Request.URL) && gen == gs.gen && len(gs.okPaths) < maxOKPaths {
		gs.okPaths[key] = true
	}
	if !suspect && status >= 200 && status < 300 && gen == gs.gen && isHTML(ex) {
		gs.tokens.learn(ex.Body, gen)
	}
	gs.mu.Unlock()
	if !suspect {
		return failing && c.checkBroken(ctx, gs, ex, gen)
	}
	// A request that ended the session (a sign-out link) is not sent again:
	// it would end the new one too.
	// A 401 may be an API's own token refused (a burst of them costs one
	// check); a redirect to the sign-in page is checked each time.
	strong := ended || (ex.Response.StatusCode != http.StatusUnauthorized && !weak)
	return c.recover(ctx, gs, ex.Request.URL, gen, strong) && !ended
}

type needsSessionKey struct{}

// NeedsSession marks requests for something a signed-in page showed or
// used (an API request its script made): refused, or sent to the sign-in
// page, one says the session is lost, though this client hasn't had it
// answered before.
func NeedsSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, needsSessionKey{}, true)
}

func (gs *guardState) loginPage(u *url.URL) bool {
	return gs.g.LoginPath != "" && strings.TrimSuffix(u.Path, "/") == strings.TrimSuffix(gs.g.LoginPath, "/")
}

// toLogin reports whether ex redirects to the sign-in page.
func (gs *guardState) toLogin(ex *Exchange) bool {
	loc := ex.Response.Header.Get("Location")
	if loc == "" || ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 {
		return false
	}
	u, err := ex.Request.URL.Parse(loc)
	return err == nil && gs.loginPage(u)
}

// suspect reports whether ex suggests the session is lost, whether ex
// itself ended it (it cleared a session cookie), and whether the
// suspicion is weak (its confirmation may be cached briefly). Called with
// gs.mu held.
func (gs *guardState) suspect(ex *Exchange) (suspect, ended, weak bool) {
	g := gs.g
	// A cookie's last Set-Cookie decides: nopCommerce renews .Nop.Customer
	// by clearing it, then setting it again, in one response (and a scan
	// took each for a sign-out: 75,147 checks of the session, half its
	// requests).
	last := map[string]*http.Cookie{}
	for _, c := range ex.Response.Cookies() {
		last[c.Name] = c
	}
	for _, name := range g.CookieNames {
		if c := last[name]; c != nil && (c.MaxAge < 0 || c.Value == "" || (!c.Expires.IsZero() && c.Expires.Before(time.Now()))) {
			return true, true, false
		}
	}
	if g.LoggedOut != nil && (g.LoggedOut.Match(ex.Body) || g.LoggedOut.MatchString(ex.Response.Header.Get("Location"))) {
		return true, false, false
	}
	known := gs.okPaths[ex.Request.Method+" "+ex.Request.URL.Path] || ex.Request.Context().Value(needsSessionKey{}) != nil
	if !gs.loginPage(ex.Request.URL) && known &&
		(gs.toLogin(ex) || ex.Response.StatusCode == http.StatusUnauthorized) {
		return true, false, false
	}
	// With CheckURL, a 401 or a redirect to the sign-in page anywhere: a
	// session that ended while the crawl was on pages it hadn't fetched
	// yet shows only there. Confirmed with CheckURL, and the confirmation
	// cached briefly (pages the account may not open redirect too).
	if g.CheckURL != "" && !gs.loginPage(ex.Request.URL) && (ex.Response.StatusCode == http.StatusUnauthorized || gs.toLogin(ex)) {
		return true, false, true
	}
	if g.CheckURL != "" && g.SignedOut != nil && !gs.loginPage(ex.Request.URL) && g.SignedOut(ex) {
		return true, false, true
	}
	return false, false, false
}

// recover confirms a suspected loss (with CheckURL), signs in again, and
// reports whether the request should be retried.
func (c *Client) recover(ctx context.Context, gs *guardState, u *url.URL, gen int, strong bool) bool {
	at := u.String()
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if gs.disabled {
		return false
	}
	if gs.gen != gen {
		return true // another request already signed in again
	}
	if gs.g.CheckURL != "" {
		if !strong && time.Since(gs.checked) < checkCacheFor {
			return false
		}
		if !c.lostAt(ctx, gs) {
			gs.checked = time.Now()
			return false
		}
	}
	gs.stats.Lost++
	recent := gs.restored[:0]
	for _, t := range gs.restored {
		if time.Since(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	gs.restored = recent
	if len(gs.restored) >= gs.g.MaxRestores {
		return gs.fail(at, fmt.Sprintf("signed in again %d times in a minute: signing in doesn't keep the session", len(gs.restored)))
	}
	s, err := gs.g.Restore(guardCtx(ctx))
	if err != nil || s == nil {
		msg := "the sign-in failed"
		if err != nil {
			msg += ": " + err.Error()
		}
		return gs.fail(at, msg)
	}
	if len(gs.restored) > 0 {
		// Twice within a minute: a request may be what ends it (a value the
		// application keeps in the session). Its parameter goes without
		// the session from then on.
		if s = c.traced(guardCtx(ctx), gs, s, slices.Clone(gs.broken.recent), gs.broken.okURL[u.Path], gen); s == nil {
			return gs.fail(at, "the sign-in failed")
		}
	}
	c.setSessionOf(ctx, s)
	gs.gen++
	gs.tokens.newSession(gs.gen)
	gs.stats.Restored++
	gs.restored = append(gs.restored, time.Now())
	c.learnTokens(ctx, gs)
	return true
}

// guardCtx is the context of a request the guard makes for itself, with
// gs.mu held, where ctx is a test's. The test's edit isn't its to put back:
// that waits for gs.mu too, and the scan would stand still for good.
func guardCtx(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, guardCtxKey{}, true)
	return context.WithValue(context.WithValue(ctx, restoreKey{}, nil), editsKey{}, nil)
}

// renewRetry is how long after a failed renewal the next is tried.
const renewRetry = 30 * time.Second

// renewIfDue replaces the session when its RenewAt has passed. A failed
// renewal isn't a lost session: the current one serves until it expires,
// when a request's 401 shows it lost and recover signs in again.
func (c *Client) renewIfDue(ctx context.Context, gs *guardState) {
	s := c.sessionOf(ctx)
	if s == nil || s.RenewAt.IsZero() || time.Now().Before(s.RenewAt) {
		return
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if gs.disabled || c.sessionOf(ctx) != s || time.Since(gs.renewFailed) < renewRetry {
		return // another request renewed it, or a renewal just failed
	}
	fresh, err := gs.g.Restore(guardCtx(ctx))
	if err != nil || fresh == nil {
		gs.renewFailed = time.Now()
		return
	}
	c.setSessionOf(ctx, fresh)
	gs.gen++
	gs.tokens.newSession(gs.gen)
	gs.stats.Renewed++
}

// fail gives the session up, and reports whether the request that showed
// it lost should be sent again: a lane's are, in the scan's own session.
func (gs *guardState) fail(at, msg string) bool {
	gs.stats.Failed, gs.stats.FailedAt, gs.stats.Err = true, at, msg
	gs.disabled = true
	if gs.lane == nil {
		return false
	}
	gs.lane.session.Store(nil)
	return true
}

// learnTokens fetches the check URL in the session just signed in, for
// its anti-forgery tokens: the forms sent next carry them in place of the
// old session's. Called with gs.mu held.
func (c *Client) learnTokens(ctx context.Context, gs *guardState) {
	if gs.g.CheckURL == "" {
		return
	}
	req, err := http.NewRequestWithContext(guardCtx(ctx), http.MethodGet, gs.g.CheckURL, nil)
	if err != nil {
		return
	}
	if ex, err := c.Do(req); err == nil && ex.Response.StatusCode >= 200 && ex.Response.StatusCode < 300 && isHTML(ex) {
		gs.tokens.learn(ex.Body, gs.gen)
	}
}

// freshTokens returns a request body with the anti-forgery tokens of an
// earlier session replaced by the current session's.
// It doesn't take gs.mu: a sign-in again sends a form while it's held.
func (gs *guardState) freshTokens(body []byte, contentType string) []byte {
	return gs.tokens.refresh(body, contentType)
}

func isHTML(ex *Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html")
}

// lostAt requests the check URL and reports whether it shows the session
// lost. Called with gs.mu held.
func (c *Client) lostAt(ctx context.Context, gs *guardState) bool {
	req, err := http.NewRequestWithContext(guardCtx(ctx), http.MethodGet, gs.g.CheckURL, nil)
	if err != nil {
		return false
	}
	ex, err := c.Do(req)
	if err != nil {
		return false
	}
	s := ex.Response.StatusCode
	switch {
	case gs.toLogin(ex), s == http.StatusUnauthorized, s == http.StatusForbidden:
		return true
	case gs.g.LoggedOut != nil && gs.g.LoggedOut.Match(ex.Body), gs.g.SignedOut != nil && gs.g.SignedOut(ex):
		return true
	case gs.g.LoggedIn != nil && !gs.g.LoggedIn.Match(ex.Body):
		return true
	}
	return false
}

// retryRequest rebuilds req as it was before the session was added to it.
func retryRequest(req *http.Request, header http.Header, body []byte) *http.Request {
	r := req.Clone(context.WithValue(req.Context(), guardCtxKey{}, true))
	r.Header = header.Clone()
	if body != nil {
		r.Body = http.NoBody
		if len(body) > 0 {
			r.Body = nopCloser{bytes.NewReader(body)}
		}
		r.ContentLength = int64(len(body))
	}
	return r
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }
