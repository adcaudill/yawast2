package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/tokens"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PasswordReset{}) }

const (
	ruleResetPoisoned   = "auth.password-reset.poisoned"
	ruleResetOtherMail  = "auth.password-reset.other-address"
	ruleResetWeakToken  = "auth.password-reset.weak-token"
	ruleResetHTTPLink   = "auth.password-reset.http-link"
	ruleResetLeaked     = "auth.password-reset.token-leaked"
	ruleResetNotRevoked = "auth.password-reset.token-not-revoked"
	ruleResetReusable   = "auth.password-reset.token-reusable"
	ruleResetSessions   = "auth.password-reset.sessions-kept"
	ruleResetNoNotice   = "auth.password-reset.no-notification"
)

// PasswordReset follows the site's password reset for an account whose
// email the scan reads (the inbox), and reports what lets someone else
// take the account over:
//
//   - the reset request sent with a forged Host (or X-Forwarded-Host, and
//     the like), and the emailed link pointing at the forged host: whoever
//     owns it gets the token when the victim clicks;
//   - the request naming the account's address and another (the field
//     twice, an array, a list), and the account's reset link reaching the
//     other address;
//   - tokens that are short or follow a pattern, from the links emailed;
//   - a link over plain HTTP to an HTTPS site;
//   - the reset page sending its token to another site (in the Referer,
//     or an analytics request).
//
// For an account the scan registered, it also resets the password: with
// a link issued before a newer one (which should have revoked it), with
// the same link twice, and with a session from before still signed in;
// then with copies of one link's submission sent at once (testRace); and
// asks for ten reset emails one after the other, to see whether the site
// limits them (testRateLimit). It never resets the password of an account
// it was given.
type PasswordReset struct{}

func (PasswordReset) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.password-reset",
		Name: "Password reset",
		Description: "Requests password resets for an account whose email the scan reads, with forged hosts and extra " +
			"addresses, reads the links emailed, and, for accounts the scan registered, resets the password with old " +
			"and used links, and with one link's submission sent several times at once, and asks for ten reset emails in a " +
			"row. Needs an inbox (auth.inbox) and an account with an address there.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		// It signs in as each account; a reset ends their sessions.
		After: []string{"auth.cross-account"},
		Tags:  []string{"auth", "browser", "email"},
		Rules: []string{ruleResetPoisoned, ruleResetOtherMail, ruleResetWeakToken, ruleResetHTTPLink, ruleResetLeaked,
			ruleResetNotRevoked, ruleResetReusable, ruleResetSessions, ruleResetNoNotice, ruleResetRace, ruleResetRateLimit},
	}
}

// resetPaths are tried for the reset page after the sign-in page's links.
var resetPaths = []string{"/forgot-password", "/forgot_password", "/forgot", "/password/reset", "/password/forgot",
	"/users/password/new", "/user/forgot_password", "/account/lost_password", "/wp-login.php?action=lostpassword",
	"/index.php?option=com_users&view=reset", "/password_reset", "/password-reset", "/lost-password", "/reset-password",
	"/account/recover", "/accounts/password/reset/", "/auth/forgot-password", "/Identity/Account/ForgotPassword",
	"/customer/account/forgotpassword", "/user/password", "/password/email", "/recover"}

// resetLinkWords are the links (by text, label, or URL) to a reset page.
const resetLinksJS = `(() => {
  const re = /forgot|reset|lost ?(your )?password|recover|trouble signing|can.t (sign|log) ?in/i;
  const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const text = (a.textContent + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).trim();
    // Not a fragment of this page, nor the page itself (Nextcloud's
    // href=""): a control that shows the form in place.
    const h = (a.getAttribute('href') || '').trim();
    if (!re.test(text) || a.origin !== location.origin || out.includes(a.href) || h === '' || h.startsWith('#') ||
      (a.pathname === location.pathname && a.search === location.search)) continue;
    out.push(a.href);
    if (out.length === 3) break;
  }
  return JSON.stringify(out);
})()`

// forgedHeaders are the headers a site may build its links from, with how
// each carries the forged host.
var forgedHeaders = []struct{ name, format string }{
	{"Host", "%s"},
	{"X-Forwarded-Host", "%s"},
	{"X-Host", "%s"},
	{"X-Forwarded-Server", "%s"},
	{"Forwarded", "host=%s"},
}

// resetWait bounds the wait for an email after a variant request: the
// first request waits as long as the inbox does, and showed that mail
// comes.
const resetWait = 30 * time.Second

// minTokenLen is the shortest value in a link taken for its token.
const minTokenLen = 6

// Apart, when the account it resets is neither the scan's own nor one it
// has yet to sign in as: a reset may end its other sessions.
func (PasswordReset) Apart(env *engine.Env) bool {
	if env.Settings.Auth == nil || env.Settings.Inbox == nil {
		return false
	}
	acct := resetAccount(env.Settings.Auth)
	return acct != nil && acct.Registered && acct != env.Settings.Auth.Primary()
}

func (PasswordReset) Run(ctx context.Context, env *engine.Env) error {
	in := env.Settings.Inbox
	if in == nil || env.Settings.Auth.Empty() {
		return nil
	}
	acct := resetAccount(env.Settings.Auth)
	if acct == nil {
		env.Note("password reset not tested: no account has an address the inbox reads (give an account email:, or register:)")
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("password reset not tested: it needs Chrome or Chromium (set --browser)")
		return nil
	}
	r := &resetter{env: env, in: in, pool: pool, acct: acct, email: acct.EmailOf()}
	if problem := r.find(ctx); problem != "" {
		env.Note("password reset not tested: " + problem)
		return nil
	}
	env.Note("password reset tested on " + r.page.String() + " with " + acct.Name + " (" + r.email + ")")

	// The reset as a person asks for it: the link it emails is the
	// baseline the variants are compared with.
	first, problem := r.request(ctx, nil, nil, in.Timeout())
	if problem != "" {
		env.Note("password reset not tested: " + problem)
		return nil
	}
	r.checkLink(first)
	r.testLeak(ctx, first)
	// The links are used first: a site that limits reset emails
	// (Nextcloud's stopped after five) would leave them none if the
	// variants' requests went before.
	if acct.Registered && acct.Form != nil {
		if r.testUse(ctx) {
			r.testRace(ctx)
		}
	}
	r.testPoisoning(ctx)
	r.testOtherAddress(ctx)
	if r.useLater {
		env.AwaitLast(ctx)
		r.mu.Lock()
		r.waited, r.retries = 0, 0
		r.mu.Unlock()
		if r.testUse(ctx) {
			r.testRace(ctx)
		}
	}
	if acct.Registered && acct.Form != nil {
		r.testRateLimit(ctx)
	}
	if r.again != nil && ctx.Err() == nil {
		r.again()
	}
	r.testTokens() // every link issued, whichever test asked for it
	return nil
}

// resetAccount picks the account to reset: one the scan registered (not
// the scan's own, when there's another), else any with an address.
func resetAccount(cfg *auth.Config) *auth.Account {
	var registered, other []*auth.Account
	for _, a := range cfg.Accounts {
		if a.EmailOf() == "" {
			continue
		}
		if a.Registered && a.Form != nil {
			registered = append(registered, a)
		} else {
			other = append(other, a)
		}
	}
	if len(registered) > 1 {
		return registered[len(registered)-1]
	}
	if len(registered) == 1 {
		return registered[0]
	}
	if len(other) > 0 {
		return other[0]
	}
	return nil
}

type resetter struct {
	env   *engine.Env
	in    *inbox.Inbox
	pool  *browser.Pool
	acct  *auth.Account
	email string
	page  *url.URL
	field string // the reset form's input
	again func() // the race of one link's uses, to try again last
	// useLater: a link couldn't be had to use beside the other checks.
	useLater bool
	// via is the page the form was reached from: its link (followed again
	// for a fresh one, when the form's own address is bound to the
	// session that found it: Keycloak's), or, with viaClick, its control
	// that shows the form in place (Wiki.js).
	via      *url.URL
	viaClick bool
	viaLogin bool // the control is in the sign-in dialog, opened first (Flarum)

	// issued are the reset links emailed to the account, in order, with
	// their tokens and when they came.
	mu     sync.Mutex
	issued []issuedLink
	// waited is the time spent waiting out the site's limit on reset
	// emails; throttleNoted, that the limit was noted.
	waited        time.Duration
	throttleNoted bool
	// baseline is the first request that brought an email; retries, the
	// silent waits spent on the request now.
	baseline *httpx.Exchange
	retries  int
}

type issuedLink struct {
	link, token string
	at          time.Time
	ex          *httpx.Exchange // the request that asked for it
}

// capture is a reset request as the browser sent it, held before it left.
type capture struct {
	method, url string
	header      http.Header
	body        []byte
	cookie      string
}

// find finds the reset page: the sign-in page's links to it, then the
// usual paths.
func (r *resetter) find(ctx context.Context) string {
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return "the headless browser could not start (" + err.Error() + ")"
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	var candidates []*url.URL
	starts := []string{"/login", "/signin", "/wp-login.php", "/user/login", "/users/sign_in", "/account/login"}
	if r.acct.Form != nil && r.acct.Form.URL != "" {
		starts = append([]string{r.acct.Form.URL}, starts...)
	}
	candidates = append(candidates, r.env.Target)
	for _, p := range append(starts, resetPaths...) {
		if u, err := r.env.Target.Parse(p); err == nil {
			candidates = append(candidates, u)
		}
	}
	seen := map[string]bool{}
	linkedFrom := map[string]*url.URL{}
	for i := 0; i < len(candidates) && ctx.Err() == nil; i++ {
		u := candidates[i]
		if seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		if err := tab.Navigate(ctx, u.String()); err != nil {
			continue
		}
		wait := time.Duration(0)
		if linkedFrom[u.String()] != nil || slices.Contains(resetPaths, u.Path) {
			wait = 3 * time.Second // a page that should have the form: a single-page app draws it late
		}
		if f, err := tab.WaitReset(ctx, wait); err == nil && f.Found {
			if f.Captcha {
				return "the reset form at " + u.String() + " has a CAPTCHA"
			}
			if cur, err := browser.Evaluate[string](tab, "location.href"); err == nil {
				if cu, err := url.Parse(cur); err == nil {
					u = cu
				}
			}
			r.page, r.field, r.via = u, f.Name, linkedFrom[u.String()]
			return ""
		}
		var links []string
		if raw, err := browser.Evaluate[string](tab, resetLinksJS); err == nil && json.Unmarshal([]byte(raw), &links) == nil {
			var found []*url.URL
			for _, l := range links {
				if lu, err := url.Parse(l); err == nil && strings.EqualFold(lu.Host, r.env.Target.Host) {
					found = append(found, lu)
					if linkedFrom[lu.String()] == nil {
						linkedFrom[lu.String()] = u
					}
				}
			}
			candidates = append(append(append([]*url.URL{}, candidates[:i+1]...), found...), candidates[i+1:]...)
			if len(found) > 0 {
				continue
			}
		}
		// A control that shows the form on the same page; or one in the
		// sign-in dialog, opened first (Flarum's "Forgot password?").
		for _, login := range []bool{false, true} {
			if login && (tab.Navigate(ctx, u.String()) != nil || !tab.PressLoginControl(ctx)) {
				break
			}
			if !tab.PressResetControl(ctx) {
				continue
			}
			if f, err := tab.WaitReset(ctx, 3*time.Second); err == nil && f.Found {
				if f.Captcha {
					return "the reset form at " + u.String() + " has a CAPTCHA"
				}
				r.page, r.field, r.via, r.viaClick, r.viaLogin = u, f.Name, u, true, login
				return ""
			}
		}
	}
	return "no password reset form (one address or username, on a page that says it resets a password) found on the " +
		"sign-in page, its links, or the usual paths"
}

// capture fills the reset form with identifier in a fresh browser context
// and holds the request it sends: the page's own tokens and cookies come
// with it, fresh each time.
func (r *resetter) capture(ctx context.Context, identifier string) (*capture, error) {
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := r.openForm(ctx, tab); err != nil {
		return nil, err
	}
	h, err := tab.HoldSubmit(ctx, func() error { return tab.SubmitReset(ctx, identifier) },
		func(o browser.Outbound) bool { return browser.SubmitRequest(o, site, identifier) }, 15*time.Second)
	if err != nil {
		return nil, err
	}
	c := &capture{method: h.Method, url: h.URL, header: h.Header, body: h.Body, cookie: h.Cookie}
	return c, nil
}

// openForm brings the tab to the reset form the way find reached it: its
// address (waiting for a single-page app to draw it); failing that, the
// page that linked to it, and its link again (a fresh one, for an address
// bound to the session that found it); or the page's control that shows
// it in place.
func (r *resetter) openForm(ctx context.Context, tab *browser.Tab) error {
	if r.viaClick && r.via != nil {
		if err := tab.Navigate(ctx, r.via.String()); err != nil {
			return err
		}
		if r.viaLogin && !tab.PressLoginControl(ctx) {
			return browser.ErrNoReset
		}
		if !tab.PressResetControl(ctx) {
			return browser.ErrNoReset
		}
		if f, err := tab.WaitReset(ctx, 3*time.Second); err != nil || !f.Found {
			return browser.ErrNoReset
		}
		return nil
	}
	if err := tab.Navigate(ctx, r.page.String()); err != nil {
		return err
	}
	if f, err := tab.WaitReset(ctx, 5*time.Second); err == nil && f.Found {
		return nil
	}
	if r.via == nil || tab.Navigate(ctx, r.via.String()) != nil {
		return browser.ErrNoReset
	}
	var links []string
	if raw, err := browser.Evaluate[string](tab, resetLinksJS); err == nil && json.Unmarshal([]byte(raw), &links) == nil {
		for _, l := range links {
			lu, err := url.Parse(l)
			if err != nil || !strings.EqualFold(lu.Host, r.page.Host) || lu.Path != r.page.Path {
				continue
			}
			if tab.Navigate(ctx, l) != nil {
				break
			}
			if f, err := tab.WaitReset(ctx, 5*time.Second); err == nil && f.Found {
				return nil
			}
			break
		}
	}
	return browser.ErrNoReset
}

// send sends a captured request, as changed by edit (its headers, host)
// and body (a new body), with only its own cookies.
func (r *resetter) send(ctx context.Context, c *capture, edit func(*http.Request), body func([]byte, string) []byte) (*httpx.Exchange, error) {
	b := c.body
	if body != nil {
		b = body(b, c.header.Get("Content-Type"))
		if b == nil {
			return nil, errNoVariant
		}
	}
	// Slow: many sites send the email before they answer (Nextcloud takes
	// most of a minute).
	req, err := http.NewRequestWithContext(httpx.Slow(httpx.Anonymous(ctx)), c.method, c.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header = c.header.Clone()
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if edit != nil {
		edit(req)
	}
	return r.env.HTTP.Do(req)
}

var errNoVariant = fmt.Errorf("the request has no such variant")

// request asks for a reset for the account (with the request changed by
// edit and body) and waits up to wait for the email: its reset links on
// the target's host are kept, and the message returned.
func (r *resetter) request(ctx context.Context, edit func(*http.Request), body func([]byte, string) []byte, wait time.Duration) (*resetMail, string) {
	var ex *httpx.Exchange
	var mark inbox.Mark
	for {
		c, err := r.capture(ctx, r.email)
		if err != nil {
			return nil, "filling the reset form failed (" + err.Error() + ")"
		}
		if mark, err = r.in.Mark(ctx); err != nil {
			return nil, err.Error()
		}
		if ex, err = r.send(ctx, c, edit, body); err != nil {
			return nil, "sending the reset request failed (" + err.Error() + ")"
		}
		r.env.Log.Debug("reset requested", "method", c.method, "url", c.url, "status", ex.Response.StatusCode,
			"location", ex.Response.Header.Get("Location"), "body", truncate(string(c.body), 200))
		if !r.throttled(ctx, c, ex) {
			break
		}
	}
	if ex.Response.StatusCode >= 400 {
		return &resetMail{ex: ex}, fmt.Sprintf("the site answered the reset request %d", ex.Response.StatusCode)
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	m, err := r.in.WaitFor(wctx, mark, r.email)
	cancel()
	if err != nil && r.silentlyThrottled(ctx, ex) {
		return r.request(ctx, edit, body, wait)
	}
	r.mu.Lock()
	r.retries = 0
	if err == nil && r.baseline == nil {
		r.baseline = ex
	}
	r.mu.Unlock()
	if err != nil {
		return &resetMail{ex: ex}, "no reset email reached " + r.email + " (" + err.Error() + ")"
	}
	rm := &resetMail{ex: ex, msg: m}
	if links := m.Links(r.env.Target.Hostname()); len(links) > 0 {
		rm.link = links[0]
		rm.token = linkToken(rm.link, r.email, r.acct.Name)
		addLinkSecrets(r.env, rm.link)
		r.mu.Lock()
		r.issued = append(r.issued, issuedLink{link: rm.link, token: rm.token, at: time.Now(), ex: ex})
		r.mu.Unlock()
		r.env.Log.Debug("reset link emailed", "token", truncate(rm.token, 6), "subject", m.Subject)
	}
	return rm, ""
}

type resetMail struct {
	ex          *httpx.Exchange
	msg         *inbox.Message
	link, token string
}

// throttleWords are what a site says when it won't send another reset
// email yet; throttleFor, how long it says to wait.
var (
	throttleWords = regexp.MustCompile(`(?i)(please )?wait (a (few|couple of) )?(\d+ )?(seconds?|minutes?|before)|try again (later|in)|too many (requests|attempts)|already (been )?requested|recently requested|throttl|rate limit`)
	throttleFor   = regexp.MustCompile(`(?i)(\d+)\s*(seconds?|minutes?|mins?)`)
)

// maxThrottleWait bounds the time spent waiting out a site's limit on
// reset emails, over the whole check.
const maxThrottleWait = 10 * time.Minute

// throttled reports whether the site refused to send the reset email yet
// (in its response, or the page it redirected to), after waiting as long
// as it said (or a minute), within maxThrottleWait: the caller asks again.
func (r *resetter) throttled(ctx context.Context, c *capture, ex *httpx.Exchange) bool {
	text := string(ex.Body)
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if u, err := ex.Request.URL.Parse(loc); err == nil && strings.EqualFold(u.Host, r.env.Target.Host) {
			if req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u.String(), nil); err == nil {
				if c.cookie != "" {
					req.Header.Set("Cookie", c.cookie)
				}
				if setc := ex.Response.Header.Values("Set-Cookie"); len(setc) > 0 {
					req.Header.Set("Cookie", mergeCookies(c.cookie, setc))
				}
				if next, err := r.env.HTTP.Do(req); err == nil {
					text += " " + string(next.Body)
				}
			}
		}
	}
	text = visibleText(text)
	said := throttleWords.FindString(text)
	if said == "" {
		return false
	}
	wait := time.Minute
	if m := throttleFor.FindStringSubmatch(text[max(0, strings.Index(text, said)-80):min(len(text), strings.Index(text, said)+len(said)+80)]); m != nil {
		n, _ := strconv.Atoi(m[1])
		wait = time.Duration(n) * time.Second
		if strings.HasPrefix(strings.ToLower(m[2]), "m") {
			wait = time.Duration(n) * time.Minute
		}
		wait += 5 * time.Second
	}
	r.mu.Lock()
	left := maxThrottleWait - r.waited
	if wait > left {
		r.mu.Unlock()
		r.noteThrottle(said)
		return false
	}
	r.waited += wait
	r.mu.Unlock()
	r.env.Log.Info("the site limits reset emails; waiting", "for", wait.String(), "it said", said)
	return idle.Sleep(ctx, wait, "the limit on reset emails") == nil
}

// silentWaits are how long a silent limit on reset emails is waited out,
// one after the other: Laravel's minute, then Gitea's three.
var silentWaits = []time.Duration{65 * time.Second, 3*time.Minute + 10*time.Second}

var sentWords = regexp.MustCompile(`(?i)sent|check your|emailed|on its way|if (an|that|the|this) (account|address|email)|will receive`)

// silentlyThrottled reports whether a reset request that brought no email
// may have been held back by a limit the site doesn't announce: it showed
// the reset form again, saying nothing of an email (Gitea), or answered
// just as it did when the email came (BookStack says one is on its way
// either way). After the next of silentWaits, within maxThrottleWait, the
// caller asks again.
func (r *resetter) silentlyThrottled(ctx context.Context, ex *httpx.Exchange) bool {
	body := string(ex.Body)
	formAgain := ex.Response.StatusCode == http.StatusOK && r.field != "" && strings.Contains(body, `name="`+r.field+`"`) &&
		!sentWords.MatchString(visibleText(body))
	r.mu.Lock()
	b := r.baseline
	sameAsSent := b != nil && b.Response.StatusCode == ex.Response.StatusCode &&
		b.Response.Header.Get("Location") == ex.Response.Header.Get("Location")
	if !formAgain && !sameAsSent || r.retries >= len(silentWaits) {
		r.mu.Unlock()
		return false
	}
	wait := silentWaits[r.retries]
	if r.waited+wait > maxThrottleWait {
		r.mu.Unlock()
		r.noteThrottle("no email, and the site answered as it does when it sends one")
		return false
	}
	r.waited += wait
	r.retries++
	r.mu.Unlock()
	r.env.Log.Info("no reset email: the site may limit reset emails without saying so; waiting", "for", wait.String())
	return idle.Sleep(ctx, wait, "the limit on reset emails") == nil
}

func (r *resetter) noteThrottle(said string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.throttleNoted {
		return
	}
	r.throttleNoted = true
	r.env.Note("the site limits how often it sends reset emails (" + strconv.Quote(said) + "); the requests past " +
		maxThrottleWait.String() + " of waiting weren't tested")
}

// mergeCookies adds the cookies a response set to a Cookie header.
func mergeCookies(header string, setCookies []string) string {
	pairs := map[string]string{}
	var order []string
	add := func(name, value string) {
		if _, ok := pairs[name]; !ok {
			order = append(order, name)
		}
		pairs[name] = value
	}
	for _, p := range strings.Split(header, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			add(k, v)
		}
	}
	for _, sc := range setCookies {
		first, _, _ := strings.Cut(sc, ";")
		if k, v, ok := strings.Cut(strings.TrimSpace(first), "="); ok {
			add(k, v)
		}
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+pairs[k])
	}
	return strings.Join(out, "; ")
}

var (
	scriptStyle = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	anyTag      = regexp.MustCompile(`(?s)<[^>]+>`)
)

// visibleText is an HTML page's text, roughly: tags, scripts, and styles
// taken out.
func visibleText(s string) string {
	s = scriptStyle.ReplaceAllString(s, " ")
	s = anyTag.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}

// linkToken picks a reset link's token: its longest query value or path
// segment, at least minTokenLen long, that isn't the address or account
// name.
func linkToken(link string, not ...string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	var cands []string
	for _, vs := range u.Query() {
		cands = append(cands, vs...)
	}
	cands = append(cands, strings.Split(u.Path, "/")...)
	best := ""
	for _, c := range cands {
		if len(c) < minTokenLen || len(c) <= len(best) || strings.Contains(c, "@") || strings.Contains(c, ".") {
			continue
		}
		if slices.ContainsFunc(not, func(n string) bool { return n != "" && strings.EqualFold(n, c) }) {
			continue
		}
		if !strings.ContainsAny(c, "0123456789") && len(c) < 16 {
			continue // a word: "reset", "password"
		}
		best = c
	}
	return best
}

// checkLink reports a reset link over plain HTTP to an HTTPS site.
func (r *resetter) checkLink(m *resetMail) {
	if m.link == "" {
		r.env.Note("the reset email to " + r.email + " (" + strconv.Quote(m.msg.Subject) + ") had no link to " +
			r.env.Target.Hostname() + "; the rest of password reset not tested")
		return
	}
	if r.env.Target.Scheme == "https" && strings.HasPrefix(strings.ToLower(m.link), "http://") {
		ev := m.ex.Evidence()
		ev.Data = map[string]string{"email": r.email, "subject": m.msg.Subject, "link_scheme": "http"}
		r.env.Emit(finding.Finding{RuleID: ruleResetHTTPLink, Confidence: finding.ConfidenceCertain,
			Location: r.location(m.ex), Evidence: ev})
	}
}

func (r *resetter) location(ex *httpx.Exchange) finding.Location {
	return finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method}
}

// testPoisoning asks for a reset with each header carrying a forged host,
// and reports a header whose host the emailed link points at.
func (r *resetter) testPoisoning(ctx context.Context) {
	for _, h := range forgedHeaders {
		if ctx.Err() != nil {
			return
		}
		forged := inject.Letters(10) + ".example.net"
		value := fmt.Sprintf(h.format, forged)
		m, problem := r.request(ctx, func(req *http.Request) {
			if h.name == "Host" {
				req.Host = forged
			} else {
				req.Header.Set(h.name, value)
			}
		}, nil, min(resetWait, r.in.Timeout()))
		if problem != "" || m.msg == nil {
			r.env.Log.Debug("reset with a forged host", "header", h.name, "problem", problem)
			continue
		}
		links := m.msg.Links(forged)
		if len(links) == 0 {
			continue
		}
		ev := m.ex.Evidence()
		ev.Payload = h.name + ": " + value
		ev.Highlight = forged
		ev.Data = map[string]string{"header": h.name, "email": r.email, "subject": m.msg.Subject,
			"link_host": forged, "how": "the reset email's link points at the host the request named"}
		r.env.HTTP.AddSecrets(links...)
		if t := linkToken(links[0], r.email, r.acct.Name); t != "" {
			r.env.HTTP.AddSecrets(t)
		}
		r.env.Emit(finding.Finding{RuleID: ruleResetPoisoned, Confidence: finding.ConfidenceCertain,
			Location: r.location(m.ex), Key: h.name, Evidence: ev})
	}
}

// otherAddress shapes a request body naming the account's address and
// another: the field twice, as an array, or as a list. nil when the body
// doesn't hold the address where a variant can go.
type otherAddress struct {
	name string
	edit func(body []byte, contentType, email, other string) []byte
}

var otherAddressVariants = []otherAddress{
	{"the field twice", func(b []byte, ct, email, other string) []byte {
		if !strings.Contains(ct, "x-www-form-urlencoded") {
			return nil
		}
		v, err := url.ParseQuery(string(b))
		if err != nil {
			return nil
		}
		for k, vs := range v {
			if slices.Contains(vs, email) {
				v[k] = append(vs, other)
				return []byte(v.Encode())
			}
		}
		return nil
	}},
	{"an array", func(b []byte, ct, email, other string) []byte {
		switch {
		case strings.Contains(ct, "json"):
			var doc map[string]any
			if json.Unmarshal(b, &doc) != nil {
				return nil
			}
			if !replaceValue(doc, email, []any{email, other}) {
				return nil
			}
			out, _ := json.Marshal(doc)
			return out
		case strings.Contains(ct, "x-www-form-urlencoded"):
			v, err := url.ParseQuery(string(b))
			if err != nil {
				return nil
			}
			for k, vs := range v {
				if slices.Contains(vs, email) && !strings.HasSuffix(k, "]") {
					delete(v, k)
					v[k+"[]"] = []string{email, other}
					return []byte(v.Encode())
				}
			}
		}
		return nil
	}},
	{"a list", func(b []byte, ct, email, other string) []byte {
		list := email + "," + other
		switch {
		case strings.Contains(ct, "json"):
			var doc map[string]any
			if json.Unmarshal(b, &doc) != nil || !replaceValue(doc, email, list) {
				return nil
			}
			out, _ := json.Marshal(doc)
			return out
		case strings.Contains(ct, "x-www-form-urlencoded"):
			v, err := url.ParseQuery(string(b))
			if err != nil {
				return nil
			}
			for k, vs := range v {
				if i := slices.Index(vs, email); i >= 0 {
					vs[i] = list
					v[k] = vs
					return []byte(v.Encode())
				}
			}
		}
		return nil
	}},
}

// replaceValue replaces the first string value equal to old in doc (at
// any depth) with v.
func replaceValue(doc any, old string, v any) bool {
	switch d := doc.(type) {
	case map[string]any:
		keys := make([]string, 0, len(d))
		for k := range d {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if s, ok := d[k].(string); ok && s == old {
				d[k] = v
				return true
			}
			if replaceValue(d[k], old, v) {
				return true
			}
		}
	case []any:
		for i, x := range d {
			if s, ok := x.(string); ok && s == old {
				d[i] = v
				return true
			}
			if replaceValue(x, old, v) {
				return true
			}
		}
	}
	return false
}

// testOtherAddress names the account's address and an address of the
// inbox with no account on the site: a reset link like the account's
// reaching the other address is the account's token, sent to whoever
// chose it.
func (r *resetter) testOtherAddress(ctx context.Context) {
	other := r.in.Address("yw" + randomString(8, "abcdefghijklmnopqrstuvwxyz0123456789"))
	if strings.EqualFold(other, r.email) {
		r.env.Log.Debug("reset to another address not tested: the inbox has one address (no plus-addressing or oob)")
		return
	}
	shape := linkShape(r.firstLink())
	for _, v := range otherAddressVariants {
		if ctx.Err() != nil {
			return
		}
		var ex *httpx.Exchange
		var mark inbox.Mark
		for {
			c, err := r.capture(ctx, r.email)
			if err != nil {
				return
			}
			if mark, err = r.in.Mark(ctx); err != nil {
				return
			}
			ex, err = r.send(ctx, c, nil, func(b []byte, ct string) []byte { return v.edit(b, ct, r.email, other) })
			if err != nil || ex.Response.StatusCode >= 400 || !r.throttled(ctx, c, ex) {
				break
			}
		}
		if ex == nil || ex.Response.StatusCode >= 400 {
			continue
		}
		wctx, cancel := context.WithTimeout(ctx, min(resetWait, r.in.Timeout()))
		m, err := r.in.WaitFor(wctx, mark, other)
		cancel()
		// Drain the account's own copy, so the next variant's wait for it
		// (and the tokens kept) start clean.
		r.keepIssued(ctx, mark, ex)
		if err != nil {
			continue
		}
		var link string
		for _, l := range m.Links(r.env.Target.Hostname()) {
			if shape != "" && linkShape(l) == shape {
				link = l
				break
			}
		}
		if link == "" {
			continue // a notice ("no account with that address"), not the account's link
		}
		addLinkSecrets(r.env, link)
		ev := ex.Evidence()
		ev.Payload = v.name + ": " + r.email + ", " + other
		ev.Data = map[string]string{"variant": v.name, "account_email": r.email, "other_email": other, "subject": m.Subject,
			"how": "a reset link for the account reached the other address, which has no account on the site"}
		r.env.Emit(finding.Finding{RuleID: ruleResetOtherMail, Confidence: finding.ConfidenceCertain,
			Location: r.location(ex), Key: v.name, Evidence: ev})
		return
	}
}

// keepIssued records a reset link a variant request also sent the account,
// if one comes soon.
func (r *resetter) keepIssued(ctx context.Context, mark inbox.Mark, ex *httpx.Exchange) {
	wctx, cancel := context.WithTimeout(ctx, min(5*time.Second, r.in.Timeout()))
	defer cancel()
	m, err := r.in.WaitFor(wctx, mark, r.email)
	if err != nil {
		return
	}
	if links := m.Links(r.env.Target.Hostname()); len(links) > 0 {
		addLinkSecrets(r.env, links[0])
		r.mu.Lock()
		r.issued = append(r.issued, issuedLink{link: links[0], token: linkToken(links[0], r.email, r.acct.Name), at: time.Now(), ex: ex})
		r.mu.Unlock()
	}
}

func (r *resetter) firstLink() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.issued) == 0 {
		return ""
	}
	return r.issued[0].link
}

// linkShape is a link's scheme, host, path without its long segments,
// and query names: two reset links have the same shape.
func linkShape(link string) string {
	u, err := url.Parse(link)
	if err != nil || link == "" {
		return ""
	}
	var segs []string
	for _, s := range strings.Split(u.Path, "/") {
		if len(s) >= minTokenLen && strings.ContainsAny(s, "0123456789") {
			s = "*"
		}
		segs = append(segs, s)
	}
	var names []string
	for k := range u.Query() {
		names = append(names, k)
	}
	slices.Sort(names)
	return strings.ToLower(u.Scheme+"://"+u.Host) + strings.Join(segs, "/") + "?" + strings.Join(names, "&")
}

// testTokens looks for a pattern in the tokens the reset links carried.
func (r *resetter) testTokens() {
	r.mu.Lock()
	issued := slices.Clone(r.issued)
	r.mu.Unlock()
	var values []string
	var at []time.Time
	for _, l := range issued {
		if l.token != "" {
			values = append(values, l.token)
			at = append(at, l.at)
		}
	}
	if len(values) < 2 {
		return
	}
	p := tokens.Analyze(values, at)
	if !guessable(p) {
		return
	}
	ev := issued[0].ex.Evidence()
	ev.Data = map[string]string{"pattern": p.Kind, "detail": p.Detail, "tokens": strconv.Itoa(len(values)),
		"bits": strconv.FormatFloat(tokens.KeyspaceBits(values), 'f', 0, 64)}
	r.env.Emit(finding.Finding{RuleID: ruleResetWeakToken, Confidence: finding.ConfidenceFirm,
		Location: r.location(issued[0].ex), Key: p.Kind, Evidence: ev})
}

// testLeak opens the reset link and watches what the page sends to other
// sites: the token in a URL, a body, or a Referer leaves the site.
func (r *resetter) testLeak(ctx context.Context, m *resetMail) {
	if m.link == "" || m.token == "" {
		return
	}
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	tap, err := tab.StartTap(nil)
	if err != nil {
		return
	}
	_ = tab.Navigate(ctx, m.link)
	tab.Settle(ctx)
	tap.Stop()
	for _, o := range tap.Drain() {
		u, err := url.Parse(o.URL)
		if err != nil || strings.EqualFold(u.Hostname(), site) || strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(site)) {
			continue
		}
		where := ""
		switch {
		case strings.Contains(o.URL, m.token) || strings.Contains(o.URL, url.QueryEscape(m.token)):
			where = "the URL"
		case bytes.Contains(o.Body, []byte(m.token)):
			where = "the body"
		case strings.Contains(headerValue(o.Headers, "Referer"), m.token):
			where = "the Referer header"
		default:
			continue
		}
		ev := m.ex.Evidence()
		ev.Data = map[string]string{"to": u.Hostname(), "in": where, "type": o.Type,
			"how": "opening the reset link, the page sent its token to another site"}
		r.env.Emit(finding.Finding{RuleID: ruleResetLeaked, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: r.page.String(), Method: http.MethodGet}, Key: u.Hostname(), Evidence: ev})
		return
	}
}

func headerValue(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// testUse resets a registered account's password: signed in first (a
// session from before the reset, and some sites revoke reset links when
// the account signs in), it asks for two links, then resets with the
// older (which the newer should have revoked), uses the link that worked
// again, and checks the session from before. Each password set is the
// account's from then on.
//
// It reports whether a link was used once and refused after (the race
// test's starting point).
func (r *resetter) testUse(ctx context.Context) bool {
	before, problem := signInAccount(ctx, r.env, r.acct, signInApart)
	var o *oracle
	if problem == "" {
		o = findOracle(ctx, r.env, before)
	}
	older, problem := r.request(ctx, nil, nil, r.in.Timeout())
	if problem != "" || older.link == "" {
		if problem != "" && !r.env.Last() {
			// Other checks ask for this page too, and a limit counts
			// theirs (BookStack's, by address).
			r.useLater = true
			r.env.Log.Debug("reset links are used when the other checks are done", "problem", problem)
			return false
		}
		r.env.Note("password reset links not used: " + firstNonEmpty(problem, "the reset email had no link"))
		return false
	}
	newer, problem := r.request(ctx, nil, nil, r.in.Timeout())
	if problem != "" || newer.link == "" || newer.link == older.link {
		why := problem
		switch {
		case why != "":
		case newer.link == "":
			why = "the second reset email had no link"
		default:
			why = "the second reset email held the same link"
		}
		r.env.Note("whether a newer reset link revokes an older one not tested: " + why)
		newer = nil
	}
	var used *resetMail
	// Mail from here on: the notice that the password was reset.
	noticeMark, markErr := r.in.Mark(ctx)
	if r.resetWith(ctx, older.link) {
		used = older
		if newer != nil {
			ev := older.ex.Evidence()
			ev.Data = map[string]string{"email": r.email,
				"how": "a reset link set the password after a newer link was emailed"}
			r.env.Emit(finding.Finding{RuleID: ruleResetNotRevoked, Confidence: finding.ConfidenceCertain,
				Location: r.location(older.ex), Evidence: ev})
		}
	} else if newer != nil && r.resetWith(ctx, newer.link) {
		used = newer
	}
	if used == nil {
		r.env.Note("the reset links emailed to " + r.email + " didn't set a password the account then signed in with; " +
			"reusing a link, and sessions after a reset, not tested")
		return false
	}
	if markErr == nil {
		r.testNotice(ctx, noticeMark, used)
	}
	if o != nil {
		if ex, err := o.get(ctx, r.env, before.session); err == nil && o.isSignedIn(ex) {
			ev := ex.Evidence()
			ev.Data = map[string]string{"checked_at": o.url,
				"how": "a session signed in before the password was reset is still signed in after it"}
			r.env.Emit(finding.Finding{RuleID: ruleResetSessions, Confidence: finding.ConfidenceFirm,
				Location: r.location(used.ex), Evidence: ev})
		}
	}
	if r.resetWith(ctx, used.link) {
		ev := used.ex.Evidence()
		ev.Data = map[string]string{"email": r.email, "how": "a reset link set the password a second time"}
		r.env.Emit(finding.Finding{RuleID: ruleResetReusable, Confidence: finding.ConfidenceCertain,
			Location: r.location(used.ex), Evidence: ev})
		return false
	}
	return true
}

// noticeWait is how long a notice of a reset password is waited for.
const noticeWait = 45 * time.Second

// noticeWords are what an email telling the user the password changed
// says, in the past tense: a reset link's email ("Reset your password",
// "Password reset") says what to do, not what was done.
// Nextcloud names the account between: "Password for alice changed on
// Nextcloud".
var noticeWords = regexp.MustCompile(`(?i)password (has been|was|has just been) (changed|reset|updated|set)|password (changed|updated)\b|` +
	`password for \S+ (has been |was )?(changed|reset|updated)\b|` +
	`(changed|updated) your password|(we|you) (have |just )?reset your password|security (alert|notice|notification)|account (was|has been) (updated|changed)`)

// testNotice waits for the email telling the account its password was
// reset (OWASP ASVS V6.3.7), since mark: none within noticeWait is
// reported. A reset link (a newer request) isn't one.
func (r *resetter) testNotice(ctx context.Context, mark inbox.Mark, used *resetMail) {
	wctx, cancel := context.WithTimeout(ctx, noticeWait)
	defer cancel()
	_, err := r.in.Wait(wctx, mark, func(m *inbox.Message) bool {
		if !m.SentTo(r.email) {
			return false
		}
		return noticeWords.MatchString(m.Subject + " " + m.Plain())
	})
	if err == nil {
		return
	}
	if ctx.Err() != nil {
		return
	}
	ev := used.ex.Evidence()
	ev.Data = map[string]string{"email": r.email, "waited": noticeWait.String(),
		"how": "after a reset link set the account's password, no email told the account its password was changed"}
	r.env.Emit(finding.Finding{RuleID: ruleResetNoNotice, Confidence: finding.ConfidenceFirm,
		Location: r.location(used.ex), Evidence: ev})
}

// resetWith opens link, sets a new password on the page it leads to, and
// signs in with it: true, with the account's password changed, if that
// works.
func (r *resetter) resetWith(ctx context.Context, link string) bool {
	pw, _, ok := r.setPassword(ctx, link)
	if !ok {
		return false
	}
	try := *r.acct
	form := *r.acct.Form
	form.Password = auth.NewSecret(pw)
	try.Form = &form
	if _, problem := signInAccount(ctx, r.env, &try, signInApart); problem != "" {
		r.env.Log.Debug("signing in after a reset", "problem", problem)
		return false
	}
	r.acct.Form.Password = auth.NewSecret(pw)
	return true
}

// setPassword opens link and sets a new password on the page it leads to:
// the password, and the browser's session once it was set (nil: none, or
// the page asked for the authenticator's code too, which signs in rightly).
// The account isn't changed: the caller signs in with the password first.
func (r *resetter) setPassword(ctx context.Context, link string) (string, *httpx.Session, bool) {
	r.mu.Lock()
	which := slices.IndexFunc(r.issued, func(l issuedLink) bool { return l.link == link })
	r.mu.Unlock()
	r.env.Log.Debug("resetting with a link", "issued", which, "of", len(r.issued), "token", truncate(linkToken(link, r.email, r.acct.Name), 6))
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return "", nil, false
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.Navigate(ctx, link); err != nil {
		return "", nil, false
	}
	tab.PressOnly(ctx)
	if lf, err := tab.FindLogin(); err == nil && lf.Found && lf.Identifier {
		r.env.Log.Debug("reset link led to a sign-in page", "text", truncate(tab.Text(300), 300))
		return "", nil, false // a sign-in page: the link didn't work
	}
	pw := resetPassword(r.acct)
	r.env.HTTP.AddSecrets(pw)
	id := browser.Identity{Email: r.email, Username: r.acct.Username}
	coded := false
	if key, ok := r.acct.TOTPKey(); ok {
		id.Code = func(ctx context.Context) (string, error) {
			coded = true
			return currentCode(ctx, key)
		}
	}
	if set, err := tab.SetPassword(ctx, pw, id); !set {
		r.env.Log.Debug("reset link's page took no password", "err", err, "text", truncate(tab.Text(300), 300))
		return "", nil, false
	}
	r.env.Log.Debug("reset link's page took the password", "text", truncate(tab.Text(300), 300))
	var sess *httpx.Session
	if c, _, err := tab.Cookies(r.env.Target); err == nil && c != "" && !coded {
		sess = &httpx.Session{Cookie: c, Secrets: cookieValues(c)}
	}
	return pw, sess, true
}

// resetPassword is a new password of the shape the account's has (its
// length and kinds of character), so the site's rules take it as they
// took the first.
func resetPassword(acct *auth.Account) string {
	old := acct.Form.Password.Value()
	alnum := "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	n := max(len(old), 12)
	open, close := "Yw7", "Qk4"
	if strings.ContainsAny(old, "!@") {
		open, close = "Yw7!", "Qk4@"
	} else if strings.ContainsAny(old, "-_") {
		open, close = "Yw7-", "Qk4_"
	}
	return open + randomString(n-len(open)-len(close), alnum) + close
}

// guessable says whether emailed tokens' pattern makes them guessable:
// one (a counter, the time, a hash of either), or a keyspace too small.
// Under 128 bits is a session token's bar: random tokens of fewer
// (WordPress's activation keys, about 119 bits; Wiki.js's reset tokens,
// 21 characters, 126) are not guessable, nor is a short random code of 32
// bits or more, which no one guesses online.
func guessable(p tokens.Pattern) bool {
	return p.Kind != "" && p.Kind != "under-128" && (p.Kind != "short" || p.Bits < 32)
}
