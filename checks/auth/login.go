package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Login{}) }

// loginPaths are tried, after the target page, when no sign-in page is
// configured.
var loginPaths = []string{"/login", "/signin", "/sign-in", "/log-in", "/user/login", "/users/sign_in", "/account/login",
	"/accounts/login", "/auth/login", "/admin/login", "/wp-login.php",
	"/Identity/Account/Login", "/Account/Login", "/customer/account/login", "/session/new", "/user/signin", "/login.php",
	"/login.aspx", "/member/login", "/portal/login"}

// signInLinks finds the target page's links to a sign-in page (by their
// text, label, or URL), as yawast-ng clicked a visible "log in" link:
// same-origin, at most three.
const signInLinks = `(() => {
  const re = /\b(log|sign)[\s_-]?(in|on)\b|\blogin\b|\bsignin\b|\bmy account\b/i;
  const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const text = (a.textContent + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).trim();
    if (!re.test(text) || /log[\s_-]?out|sign[\s_-]?out/i.test(text)) continue;
    if (a.origin !== location.origin || out.includes(a.href)) continue;
    out.push(a.href);
    if (out.length === 3) break;
  }
  return JSON.stringify(out);
})()`

// Login signs in as the scan's account (env.Settings.Auth.Primary()) before
// the crawl, by its method: through the headless browser for a sign-in form
// (so HTML forms and script-driven sign-ins both work), or by sending its
// credentials as they are (HTTP Basic, a bearer token, headers, a cookie).
// The session it gets (cookies, and the bearer token the app sends, if
// any) goes with every later request to the account's hosts, and the
// browser's tabs share it. Secrets are redacted from evidence. When the
// sign-in fails, the scan continues unauthenticated, with a note. The
// session is watched for the rest of the scan (httpx.SessionGuard): when it
// is lost, yawast signs in again and retries the request.
type Login struct{}

func (Login) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.login",
		Name: "Sign in (authenticated scan)",
		Description: "Signs in as the scan's account (--login-user, or the first account in the configuration's auth " +
			"section): through the headless browser for a sign-in form, or with HTTP Basic, a token, or headers. The " +
			"session goes with every request to the target.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"auth", "browser"},
		Observes:      []string{"auth.session", "auth.registered"},
		Rules:         []string{ruleEmailFactor, ruleWeakCode},
	}
}

func (Login) Run(ctx context.Context, env *engine.Env) error {
	// Accounts the scan makes itself (opt-in), before signing in: the
	// first is the scan's own when none is given.
	if cfg := env.Settings.Auth; cfg != nil && cfg.Register != nil {
		registerAccounts(ctx, env)
	}
	acct := env.Settings.Auth.Primary()
	if acct == nil {
		return nil
	}
	in, problem := signInAccount(ctx, env, acct, signInFirst)
	if problem != "" {
		env.Note(problem + "; the scan is unauthenticated")
		return nil
	}
	env.HTTP.SetSession(in.session)
	info := facts.SessionInfo{LoginURL: in.page, User: acct.User(), Cookie: in.session.Cookie, SameSite: in.sameSite}
	if u, err := url.Parse(in.landing); err == nil && in.landing != "" && strings.EqualFold(u.Host, env.Target.Host) {
		// Without a query that holds the password (a sign-in sent by GET
		// lands on its own URL): crawled, it would sign in again.
		if pw := acct.Password(); pw != "" && (strings.Contains(u.RawQuery, pw) || strings.Contains(u.RawQuery, url.QueryEscape(pw))) {
			u.RawQuery = ""
		}
		info.Landing = u
	}
	if u, err := url.Parse(in.adminLanding); err == nil && in.adminLanding != "" && strings.EqualFold(u.Host, env.Target.Host) {
		info.AdminLanding = u
	}
	info.CodeEmailed = in.codeSent && in.codeSource == "email"
	engine.Set(env.KB, facts.Session, info)
	if guard := sessionGuard(ctx, env, acct, in); guard != nil {
		env.HTTP.SetSessionGuard(guard)
	}
	// Signed in, perhaps as an administrator: the administration area's
	// forms aren't sent (see facts.AdminArea), whichever check asks.
	if !env.Settings.Destructive {
		env.HTTP.AddHarmful(func(method string, u *url.URL) bool {
			_, in := facts.InAdminArea(env, method, u)
			return in
		})
	}

	subject := env.Target.String()
	if in.page != nil {
		subject = in.page.String()
	}
	data := map[string]string{"account": acct.Name, "method": acct.Kind(), "user": acct.User(), "cookies": strings.Join(in.cookies, ", "), "scripted": boolString(in.scripted)}
	if a := in.session.Headers.Get("Authorization"); a != "" {
		scheme, _, _ := strings.Cut(a, " ")
		data["authorization"] = scheme
	}
	if acct.OAuth2 != nil {
		data["client"] = acct.OAuth2.ClientID
	}
	if in.codeSent {
		data["second_factor"] = "totp"
		if in.codeSource == "email" {
			data["second_factor"] = "email code"
		}
	}
	env.Observe(finding.Observation{Kind: "auth.session", Subject: subject, Value: "signed in", Data: data})
	// Email as a factor (ASVS V6.3.6): whoever reads the mailbox signs in.
	switch {
	case acct.Kind() == auth.KindMagic:
		emitEmailFactor(env, subject, "the site signs in by a link or code it emails, alone: email is the only factor")
	case in.codeSource == "email":
		emitEmailFactor(env, subject, "the site's second factor is a code it emails, after the password")
	}
	// A short emailed code (ASVS V6.5.4).
	if in.emailedCode != "" {
		emitWeakCode(env, subject, "emailed sign-in", []string{in.emailedCode})
	}
	return nil
}

const (
	ruleEmailFactor = "auth.email-factor"
	ruleWeakCode    = "auth.mfa.weak-code"
)

func emitEmailFactor(env *engine.Env, at, how string) {
	env.Emit(finding.Finding{RuleID: ruleEmailFactor, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: at}, Key: "email-factor", Evidence: finding.Evidence{Data: map[string]string{"how": how}}})
}

// sessionGuard returns the guard that watches acct's session (signed in
// as in) and signs in again when it is lost, or nil when it can't be
// watched.
//
// A browser sign-in is always watched: a lost session shows as a redirect
// to its sign-in page, a cleared session cookie, or a 401 where the
// session was served. An OAuth2 token, or a command's, is always watched
// too, and a new one fetched when it's lost (and before it expires; see httpx.Session's
// RenewAt). Credentials sent as given have no sign-in to return to and
// can't be renewed, so they are watched only when the account says how to
// tell (check: url, logged-out), and a confirmed loss marks the scan
// incomplete.
func sessionGuard(ctx context.Context, env *engine.Env, acct *auth.Account, in *signedIn) *httpx.SessionGuard {
	guard := &httpx.SessionGuard{CookieNames: in.cookies, LoggedIn: acct.Check.LoggedIn.Re(), LoggedOut: acct.Check.LoggedOut.Re(),
		Restore: func(ctx context.Context) (*httpx.Session, error) {
			again, problem := signInAccount(ctx, env, acct, signInAgain)
			if problem != "" {
				return nil, errors.New(problem)
			}
			return again.session, nil
		}}
	if in.page != nil {
		guard.LoginPath = in.page.Path
	}
	if !acct.Renewable() {
		if acct.Check.URL == "" && guard.LoggedOut == nil {
			return nil
		}
		guard.Restore = func(context.Context) (*httpx.Session, error) {
			return nil, errors.New("the account's credentials no longer work, and credentials given as they are can't be renewed")
		}
	}
	switch {
	case acct.Check.URL != "":
		if u, err := env.Target.Parse(acct.Check.URL); err == nil {
			guard.CheckURL = u.String()
		}
	case !acct.Browser() && acct.Renewable() && in.served:
		// A token (OAuth2, a command's): the target page answered with it
		// at sign-in, so it tells a lost token from a page that refuses
		// it, and a 401 anywhere (an API path not yet seen) is checked.
		guard.CheckURL = env.Target.String()
	case in.page != nil:
		guard.CheckURL, guard.SignedOut = inferCheckURL(ctx, env, in)
		env.Log.Debug("a lost session is confirmed at", "url", guard.CheckURL)
	}
	// Without a second factor, whose codes are each good for one sign-in.
	if acct.Browser() && acct.Renewable() && !in.codeSent && guard.CheckURL != "" {
		guard.Another = func(ctx context.Context) (*httpx.Session, error) {
			other, problem := signInAccount(ctx, env, acct, signInApart)
			if problem != "" {
				return nil, errors.New(problem)
			}
			return other.session, nil
		}
	}
	return guard
}

// signInMode says where a browser sign-in happens (see signIn).
type signInMode int

const (
	signInFirst signInMode = iota // the scan's session, before the crawl
	signInAgain                   // the scan's session, lost and signed in again
	signInApart                   // a session of its own, shared with nothing
)

// signInAccount signs acct in by its method: through the browser (a
// form), or by sending its credentials as they are.
func signInAccount(ctx context.Context, env *engine.Env, acct *auth.Account, how signInMode) (*signedIn, string) {
	if !acct.Browser() {
		return signInDirect(ctx, env, acct, how)
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil, "signing in as " + acct.Name + " needs Chrome or Chromium (set --browser)"
	}
	return signIn(ctx, env, pool, acct, how)
}

// signInDirect makes the session of an account that signs in without the
// browser: credentials sent as they are (HTTP Basic, a bearer token,
// headers, a cookie), credentials that answer the server's challenge
// (Digest, NTLM), or a token from an OAuth2 token endpoint or a command. On the
// first sign-in, the target page refusing them (401) is a failed sign-in:
// wrong credentials, or a realm or audience that wants others.
func signInDirect(ctx context.Context, env *engine.Env, acct *auth.Account, how signInMode) (*signedIn, string) {
	cookie, headers := acct.Static()
	session := &httpx.Session{Cookie: cookie, Headers: headers, Secrets: acct.Secrets(), SendsTo: sendsTo(env, acct, nil)}
	if scheme := acct.Challenge(); scheme != "" {
		// Answered when the server asks, on the account's hosts only.
		session.Challenge = &httpx.Challenge{Scheme: scheme, User: acct.User(), Password: acct.Password(), SendsTo: session.SendsTo}
	}
	if o := acct.OAuth2; o != nil {
		if how == signInFirst && plaintextTokenURL(o) {
			env.Note("the OAuth2 client secret for " + acct.Name + " is sent to " + o.TokenURL + " without TLS")
		}
		tok, err := fetchToken(ctx, env, o)
		if err != nil {
			return nil, "signing in as " + acct.Name + " failed: " + err.Error()
		}
		headers.Set("Authorization", "Bearer "+tok.access)
		session.Secrets = append(session.Secrets, tok.access, "Bearer "+tok.access)
		session.RenewAt = tok.renewAt()
	}
	if c := acct.Command; c != nil {
		tok, err := runTokenCommand(ctx, c)
		if err != nil {
			return nil, "signing in as " + acct.Name + " failed: " + err.Error()
		}
		value := c.HeaderPrefix() + tok.access
		headers.Set(c.HeaderName(), value)
		session.Secrets = append(session.Secrets, tok.access, value)
		session.RenewAt = commandRenewAt(c, tok)
	}
	if how != signInFirst {
		return &signedIn{session: session, cookies: cookieNames(cookie), landing: env.Target.String()}, ""
	}
	ex, err := env.HTTP.Get(httpx.WithSession(httpx.Unwatched(ctx), session), env.Target.String())
	if err != nil {
		return nil, "signing in as " + acct.Name + " failed (" + err.Error() + ")"
	}
	if ex.Response.StatusCode == http.StatusUnauthorized {
		if acct.OAuth2 != nil {
			return nil, "the target refused " + acct.Name + "'s OAuth2 token (401); check its scope and audience"
		}
		return nil, "the target refused " + acct.Name + "'s " + acct.Kind() + " credentials (401); check them"
	}
	return &signedIn{session: session, cookies: cookieNames(cookie), landing: ex.Request.URL.String(),
		served: ex.Response.StatusCode >= 200 && ex.Response.StatusCode < 300}, ""
}

// cookieNames returns the names in a Cookie header value.
func cookieNames(cookie string) []string {
	var names []string
	for _, part := range strings.Split(cookie, ";") {
		if k, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k != "" {
			names = append(names, k)
		}
	}
	return names
}

// sendsTo returns where acct's session may be sent: the target's host,
// the hosts the account names, and those the app itself sent its
// Authorization header to while signing in (an API on another host name).
func sendsTo(env *engine.Env, acct *auth.Account, seen []string) func(host string) bool {
	target := env.Target.Hostname()
	return func(host string) bool {
		return acct.SendsTo(target, host) || slices.ContainsFunc(seen, func(h string) bool { return strings.EqualFold(h, host) })
	}
}

// inferCheckURL returns a page that shows whether the session is still
// good, for the session guard to confirm a suspected loss with (a 401 from
// an API that checks a token of its own, DVWA's check_token, isn't the
// scan's session ending): the page signing in led to, or one of the API
// requests the app made once signed in (a single-page app lands on a page
// anyone may see), that answers with the session and, without it, sends
// the browser to sign in (or is a 401 or 403). Where none does, one that
// answers something else without the session, and what tells that answer
// (see signedOutAnswer). "" when there's none of either.
func inferCheckURL(ctx context.Context, env *engine.Env, in *signedIn) (string, func(*httpx.Exchange) bool) {
	var other string
	var told func(*httpx.Exchange) bool
	try := func(raw string) string {
		u, tell := checkCandidate(ctx, env, in, raw)
		if tell == nil {
			return u
		}
		if other == "" {
			other, told = u, tell
		}
		return ""
	}
	for _, raw := range append([]string{in.landing}, in.gets...) {
		if u := try(raw); u != "" {
			return u, nil
		}
	}
	// A landing page anyone may see (a store's home: nopCommerce): the
	// account's pages it links to, named like one ("My
	// account", /customer/info, /Admin), and none that would do harm (Log
	// out).
	for _, raw := range accountLinks(ctx, env, in) {
		if u := try(raw); u != "" {
			return u, nil
		}
	}
	return other, told
}

// showsPasswordInput reports whether a page has a password input, as a
// sign-in form does.
func showsPasswordInput(ex *httpx.Exchange) bool {
	return (bytes.Contains(ex.Body, []byte("password")) || bytes.Contains(ex.Body, []byte("PASSWORD"))) && passwordInput.Match(ex.Body)
}

// signedOutAnswer returns what tells a page's answer without the session
// (anon, and again, both a 200) from its answer with it: a sign-in form in
// its place (Dolibarr), or one message, the same each time (OpenEMR's
// "Site ID is missing from session data!") of another length than the
// page: one that shows the time may be the same twice, and never again.
// nil when nothing does.
func signedOutAnswer(signed, anon, again *httpx.Exchange) func(*httpx.Exchange) bool {
	switch {
	case showsPasswordInput(anon) && !showsPasswordInput(signed):
		return showsPasswordInput
	case len(anon.Body) > 0 && again != nil && bytes.Equal(anon.Body, again.Body) &&
		(2*len(anon.Body) < len(signed.Body) || 2*len(signed.Body) < len(anon.Body)):
		body := anon.Body
		return func(ex *httpx.Exchange) bool { return bytes.Equal(ex.Body, body) }
	}
	return nil
}

// accountish names a link to the signed-in account's pages.
var accountish = regexp.MustCompile(`(?i)account|profile|\bmy\b|^my|settings|dashboard|admin|customer|orders|preferences|user`)

// accountLinks returns up to five of the landing page's links that look
// like the account's pages, most likely first.
func accountLinks(ctx context.Context, env *engine.Env, in *signedIn) []string {
	land, err := url.Parse(in.landing)
	if err != nil || in.landing == "" || !strings.EqualFold(land.Host, env.Target.Host) {
		return nil
	}
	req, err := http.NewRequestWithContext(httpx.Unwatched(ctx), http.MethodGet, land.String(), nil)
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	var out []string
	seen := map[string]bool{land.Path: true, in.page.Path: true}
	for _, l := range links {
		if !l.Anchor || !strings.EqualFold(l.URL.Host, env.Target.Host) || seen[l.URL.Path] ||
			(!accountish.MatchString(l.URL.Path) && !accountish.MatchString(l.Text)) ||
			inject.HazardOf(http.MethodGet, l.URL, inject.Signals{Labels: []string{l.Text}}).Found() {
			continue
		}
		seen[l.URL.Path] = true
		out = append(out, l.URL.String())
		if len(out) == 5 {
			break
		}
	}
	return out
}

// checkCandidate returns raw if it answers 200 with the session and,
// without it, sends the browser to sign in or is a 401 or 403; or answers
// 200 with something else, which signedOut tells.
func checkCandidate(ctx context.Context, env *engine.Env, in *signedIn, raw string) (check string, signedOut func(*httpx.Exchange) bool) {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || !strings.EqualFold(u.Host, env.Target.Host) || u.Path == in.page.Path {
		return "", nil
	}
	get := func(ctx context.Context) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	signed := get(httpx.Unwatched(ctx))
	if signed == nil || signed.Response.StatusCode != http.StatusOK {
		return "", nil
	}
	anon := get(httpx.Anonymous(ctx))
	if anon == nil {
		return "", nil
	}
	switch s := anon.Response.StatusCode; {
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return u.String(), nil
	case s >= 300 && s < 400:
		if loc, err := u.Parse(anon.Response.Header.Get("Location")); err == nil && loc.Path == in.page.Path {
			return u.String(), nil
		}
	case s == http.StatusOK:
		if tell := signedOutAnswer(signed, anon, get(httpx.Anonymous(ctx))); tell != nil {
			return u.String(), tell
		}
	}
	return "", nil
}

// signedIn is a session from signing in.
type signedIn struct {
	// adminLanding is the page signing in to the administration led to
	// (Form.AdminURL), if it did.
	adminLanding string
	session      *httpx.Session
	page         *url.URL // the sign-in page
	cookies      []string // the session's cookie names
	scripted     bool
	// before is the browser's cookies on the sign-in page, before signing
	// in (name to value), and landing the page signing in led to.
	before  map[string]string
	landing string
	// gets are the GET requests the app's scripts made once signed in (a
	// single-page app's API), for a page that shows the session is good.
	gets []string
	// sameSite is the session cookies' SameSite attributes.
	sameSite map[string]string
	// request is the request signing in sent the password in, if any.
	request *browser.Request
	// codeSent says signing in entered a one-time code (a second factor);
	// codeSource, where it came from: totp, or email.
	codeSent   bool
	codeSource string
	// emailedCode is the code the site emailed, that signed in.
	emailedCode string
	// served says the target page answered 2xx with the session when it
	// was made (a direct sign-in).
	served bool
}

// signIn signs in through the browser, returning the session, or why it
// failed.
//
// As signInFirst, it signs in on the shared browser context, which the
// browser checks then use. As signInAgain, it signs in from a browser
// context of its own, then gives the other tabs its cookies. Until the sign-in is done, the scan's requests and
// the other tabs' page loads are signed out, and on a site that keeps the
// sign-in form's token in the session and replaces it each time the form
// is shown (DVWA: a signed-out page load redirects to login.php), any
// that shared the new session would replace the token between loading the
// form and sending it. As signInApart, it signs in from a browser context
// of its own, and shares nothing: another account's session, which the
// scan's tabs keep out of.
// onceKey marks a sign-in to make once, without the retries a refused one
// gets: a password chosen to be wrong (signInOnce).
type onceKey struct{}

// signInOnce returns a context whose sign-in is tried once: each try with
// a wrong password counts toward a lockout.
func signInOnce(ctx context.Context) context.Context { return context.WithValue(ctx, onceKey{}, true) }

// headersKey carries headers for a sign-in's browser to send with every
// request (signInWithHeaders).
type headersKey struct{}

// signInWithHeaders returns a context whose sign-ins, in a browser context
// of their own, send headers with every request: a client address, to test
// a limit kept by one.
func signInWithHeaders(ctx context.Context, headers map[string]string) context.Context {
	return context.WithValue(ctx, headersKey{}, headers)
}

func signIn(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account, how signInMode) (*signedIn, string) {
	if how == signInFirst {
		tab, err := pool.NewTab(ctx, nil)
		if err != nil {
			return nil, "the headless browser could not start (" + err.Error() + ")"
		}
		defer tab.Close()
		return signInTab(ctx, env, tab, acct)
	}
	// Up to three attempts, each in a new context: a sign-in that worked
	// at the start of the scan and fails now was most likely refused for
	// the moment, not for its credentials.
	var in *signedIn
	problem := ""
	attempts := 3
	if ctx.Value(codeOverrideKey{}) != nil || ctx.Value(onceKey{}) != nil {
		attempts = 1 // a code or password chosen to test the site: its refusal is the answer
	}
	for attempt := range attempts {
		if ctx.Err() != nil {
			break
		}
		tab, err := pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return nil, "the headless browser could not start (" + err.Error() + ")"
		}
		if h, _ := ctx.Value(headersKey{}).(map[string]string); len(h) > 0 {
			if err := tab.SetExtraHeaders(h); err != nil {
				tab.Close()
				return nil, "the headless browser could not set the request headers (" + err.Error() + ")"
			}
		}
		in, problem = signInTab(ctx, env, tab, acct)
		if problem != "" {
			tab.Close()
			env.Log.Debug("signing in again failed", "attempt", attempt+1, "problem", problem)
			// A site that limits sign-ins and says for how long (Wiki.js:
			// "try again in 44 seconds"): waited out, within reason.
			if m := askedWait.FindStringSubmatch(problem); m != nil && attempt+1 < attempts {
				if d, err := time.ParseDuration(m[1]); err == nil && d <= maxSiteWait {
					_ = idle.Sleep(ctx, d+time.Second, "the limit on sign-ins")
				}
			}
			continue
		}
		if how == signInApart {
			tab.Close()
			return in, ""
		}
		// The shared context gets the new session, for the browser checks.
		if cookies, err := tab.ExportCookies(); err == nil {
			if shared, err := pool.NewTab(ctx, nil); err == nil {
				if err := shared.ImportCookies(cookies); err != nil {
					env.Log.Debug("sharing the new session's cookies", "err", err)
				}
				shared.Close()
			}
		}
		tab.Close()
		return in, ""
	}
	return nil, problem
}

// maxSiteWait bounds the wait a site asks for between sign-ins that is
// waited out.
const maxSiteWait = 2 * time.Minute

// askedWait finds the wait a refused sign-in's problem reports.
var askedWait = regexp.MustCompile(`the site asks to wait (\S+): too many sign-ins`)

// waitWords are what a page says when it limits requests, and for how
// long: "Too many requests, please try again in 44 seconds".
var waitWords = regexp.MustCompile(`(?i)(?:too many|rate.?limit|slow down|try again)[^.\n]{0,60}?\b(?:in|after)\s+(\d{1,4})\s*(seconds?|secs?|s|minutes?|mins?)\b`)

// siteWait returns the wait a page asks for, or 0.
func siteWait(text string) time.Duration {
	m := waitWords.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	if strings.HasPrefix(strings.ToLower(m[2]), "m") {
		return time.Duration(n) * time.Minute
	}
	return time.Duration(n) * time.Second
}

// cookieMap parses a Cookie header value.
func cookieMap(header string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(header, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			m[k] = v
		}
	}
	return m
}

// signInTab signs acct in on tab, which stays signed in.
func signInTab(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account) (*signedIn, string) {
	return signInWith(ctx, env, tab, acct, acct.User(), acct.Password(), acct == env.Settings.Auth.Primary())
}

// signInWith signs in on tab at acct's sign-in page (or one found), as
// user with password (acct's own, or a variation of them); record says to
// record where the password went (once is enough).
func signInWith(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account, user, password string, record bool) (*signedIn, string) {
	cfg := struct{ URL, Password string }{acct.LoginURL(), password}
	// The 1Password item's website, when it's this site's.
	if u, err := url.Parse(acct.ItemURL()); cfg.URL == "" && err == nil && acct.ItemURL() != "" && strings.EqualFold(u.Host, env.Target.Host) {
		cfg.URL = u.String()
	}
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.WatchWebAuthn(); err != nil {
		env.Log.Debug("watching for passkey requests", "err", err)
	}

	// A passkey: the virtual authenticator holds it before any page loads,
	// so a page that asks for it as it loads is answered too.
	key, hasKey := acct.PasskeyKey()
	if hasKey {
		if err := tab.AddAuthenticator(&browser.Passkey{RPID: key.RPID, CredentialID: key.CredentialID, PrivateKey: key.PrivateKey,
			UserHandle: key.UserHandle, UserName: key.UserName}); err != nil {
			return nil, "the headless browser's passkey authenticator could not start (" + err.Error() + ")"
		}
	}
	// The inbox's position before anything is sent: a code the site emails
	// for this sign-in arrives after it.
	var mark *inbox.Mark
	if in, email := env.Settings.Inbox, acct.EmailOf(); in != nil && email != "" {
		if m, err := in.Mark(ctx); err == nil {
			mark = &m
		} else {
			env.Log.Debug("marking the inbox", "err", err)
		}
	}
	passkeyOnly := acct.Passkey != nil
	var page *url.URL
	var fields browser.LoginFields
	var beforeHeader string
	var attempt *browser.LoginAttempt
	switch {
	case acct.Script != nil:
		beforeHeader, _, _ = tab.Cookies(env.Target)
		var problem string
		if attempt, page, problem = scriptSignIn(ctx, env, tab, acct); problem != "" {
			return nil, problem
		}
		fields.Scripted = true
	case acct.MagicLink != nil:
		page, fields = findLoginPage(ctx, env, tab, cfg.URL, false)
		if page == nil {
			where := "the target page or the usual sign-in paths"
			if cfg.URL != "" {
				where = cfg.URL
			}
			return nil, "no sign-in page asking for an email address found at " + where + " (set magic-link.url)"
		}
		beforeHeader, _, _ = tab.Cookies(env.Target)
		var problem string
		if attempt, problem = magicLinkSignIn(ctx, env, tab, acct, page, mark); problem != "" {
			return nil, problem
		}
	default:
		page, fields = findLoginPage(ctx, env, tab, cfg.URL, passkeyOnly)
		if page == nil {
			where := "the target page or the usual sign-in paths"
			if cfg.URL != "" {
				where = cfg.URL
			}
			if passkeyOnly {
				return nil, "no passkey sign-in (a passkey button, or a username step) found at " + where + " (set passkey.url)"
			}
			return nil, "no sign-in form (a username and a password input, or a username step) found at " + where + " (set --login-url)"
		}
		beforeHeader, _, _ = tab.Cookies(env.Target)
		if passkeyOnly {
			var problem string
			if attempt, problem = passkeySignIn(ctx, tab, page, fields, user); problem != "" {
				return nil, problem
			}
		} else {
			var err error
			if attempt, err = tab.SubmitLogin(ctx, user, cfg.Password); err != nil {
				return nil, "signing in at " + page.String() + " failed (" + err.Error() + ")"
			}
			if record {
				recordPasswordURLs(env, page, attempt, cfg.Password)
			}
			// A security key after the password: a page that asks for it as
			// it loads was answered; one with a button gets it pressed.
			if hasKey && tab.PasskeyUsed() == 0 && tab.HasPasskeyButton() {
				next, err := tab.ClickPasskey(ctx)
				if err != nil {
					return nil, "using the passkey at " + page.String() + " failed (" + err.Error() + ")"
				}
				attempt.Then(next)
			}
		}
	}
	if out, ok := ctx.Value(attemptKey{}).(**browser.LoginAttempt); ok {
		*out = attempt
	}
	// A second factor: the code the account's authenticator shows now, or
	// the one the site emails.
	codeFrom, emailed := "", ""
	if attempt.CodeAsked {
		code, source := codeSource(env, acct, mark)
		if source == "email" {
			read := code
			code = func(ctx context.Context) (string, error) {
				c, err := read(ctx)
				emailed = c
				return c, err
			}
		}
		if f, ok := ctx.Value(codeOverrideKey{}).(func(context.Context) (string, error)); ok {
			code, source = f, "chosen"
		}
		// A recovery code: the prompt's way to enter one, if it has one.
		if ctx.Value(recoveryKey{}) != nil && tab.UseRecovery(ctx) && !tab.AsksForCode() {
			return nil, "signing in at " + page.String() + ": the recovery code page asks for nothing yawast can fill"
		}
		if code == nil {
			return nil, "signing in at " + page.String() + " as " + user + " asks for a one-time code after the password; " +
				"give the account's authenticator secret (totp), or an inbox the site emails the code to"
		}
		if err := tab.SubmitCode(ctx, attempt, code); err != nil {
			return nil, "entering the one-time code at " + page.String() + " failed (" + err.Error() + ")"
		}
		if attempt.CodeAsked {
			if out, ok := ctx.Value(refusalKey{}).(*string); ok {
				*out, _ = browser.Evaluate[string](tab, "document.body ? document.body.innerText.slice(0, 4000) : ''")
			}
			why := "check the totp secret, and this machine's clock"
			if source == "email" {
				why = "the emailed code didn't work"
			}
			return nil, "signing in at " + page.String() + " as " + user + " did not succeed: " + codeRefused + " (" + why + ")"
		}
		codeFrom = source
	}
	if attempt.KeyAsked && !hasKey {
		return nil, "signing in at " + page.String() + " as " + user + " asks for a passkey or security key after the password; " +
			"give the account's passkey (form: {passkey: ...}; yawast auth passkey register makes one)"
	}
	if !passkeyOnly && acct.Script == nil && !attempt.PasswordSent && cfg.Password != "" {
		return nil, "signing in at " + page.String() + " as " + user + " did not succeed (the username step didn't lead to " +
			"a password input); check the username"
	}
	// Signed in: the password input is gone, or the browser went on to
	// another page that isn't a sign-in form again (MantisBT sends an
	// administrator with the default password to a page asking for a new
	// one, with two password inputs); and nothing was refused.
	if !attempt.SignedIn() || rejected(attempt.Final()) {
		var sent []string
		for _, r := range attempt.Requests {
			sent = append(sent, r.Method+" "+r.URL+" "+strconv.Itoa(r.Status))
		}
		// What the page says (DVWA: "CSRF token is incorrect"), not the
		// requests' bodies, which hold the password.
		text, _ := browser.Evaluate[string](tab, "document.body ? document.body.innerText.slice(0, 300) : ''")
		env.Log.Debug("sign-in refused", "page", page.String(), "location", attempt.Location, "password_gone", attempt.PasswordGone,
			"sign_in_shown", attempt.SignInShown, "asked_again", attempt.AskedAgain, "passkey_used", tab.PasskeyUsed(),
			"requests", strings.Join(sent, ", "), "text", text)
		if passkeyOnly || tab.PasskeyUsed() > 0 {
			return nil, "signing in with the passkey at " + page.String() + " did not succeed (the site refused it, or still asks " +
				"to sign in); check that the passkey is registered for this site's account"
		}
		if wait := siteWait(text); wait > 0 {
			return nil, "signing in at " + page.String() + " as " + user + " did not succeed (the site asks to wait " +
				wait.String() + ": too many sign-ins)"
		}
		return nil, "signing in at " + page.String() + " as " + user + " did not succeed (the sign-in form is still shown, " +
			"or the server refused it); check the credentials"
	}

	env.Log.Debug("signed in", "page", page.String(), "location", attempt.Location, "password_gone", attempt.PasswordGone,
		"sign_in_shown", attempt.SignInShown, "form_again", attempt.FormAgain, "filled", strings.Join(attempt.Filled, " "))
	// The administration's own sign-in (Joomla's /administrator/): the same
	// credentials, its session's cookies beside the site's.
	adminLanding := ""
	if a := acct.Form; a != nil && a.AdminURL != "" {
		adminLanding = signInAdmin(ctx, env, tab, a.AdminURL, user, password)
	}
	// The session: the browser's cookies for the target, and the bearer
	// token the app's own requests carry (single-page apps keep it in
	// storage, not cookies).
	cookie, names, err := tab.Cookies(env.Target)
	if err != nil {
		env.Log.Debug("reading cookies", "err", err)
	}
	sameSite := map[string]string{}
	if all, err := tab.ExportCookies(); err == nil {
		for _, c := range all {
			if slices.Contains(names, c.Name) {
				sameSite[c.Name] = string(c.SameSite)
			}
		}
	}
	headers := http.Header{}
	_ = tab.Navigate(ctx, env.Target.String())
	after := tab.Requests()
	// The app's GETs: those the sign-in's own page made once signed in
	// (Ghost's admin, at /ghost/, asks for users/me there; the site's root
	// is its public pages), then the root's.
	var gets []string
	for _, req := range append(slices.Clone(attempt.Requests), after...) {
		if u, err := url.Parse(req.URL); err == nil && req.Method == http.MethodGet && strings.EqualFold(u.Host, env.Target.Host) &&
			path.Ext(u.Path) == "" && len(gets) < 12 {
			gets = append(gets, req.URL)
		}
	}
	var authHosts []string
	for _, req := range append(attempt.Requests, after...) {
		for k, v := range req.Headers {
			if strings.EqualFold(k, "Authorization") && v != "" {
				headers.Set("Authorization", v)
				if u, err := url.Parse(req.URL); err == nil && !slices.Contains(authHosts, u.Hostname()) {
					authHosts = append(authHosts, u.Hostname())
				}
			}
		}
	}
	// Credentials the account sends as they are (an API key), besides
	// what signing in got.
	staticCookie, staticHeaders := acct.Static()
	for k, v := range staticHeaders {
		if headers.Get(k) == "" {
			headers[k] = v
		}
	}
	if staticCookie != "" {
		cookie = mergeCookie(cookie, staticCookie)
	}
	secrets := append([]string{cfg.Password}, acct.Secrets()...)
	for _, part := range strings.Split(cookie, ";") {
		if _, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && v != "" {
			secrets = append(secrets, v)
		}
	}
	if a := headers.Get("Authorization"); a != "" {
		_, token, _ := strings.Cut(a, " ")
		secrets = append(secrets, a, token)
	}
	if cookie == "" && len(headers) == 0 {
		return nil, "signed in at " + page.String() + ", but found no session cookie or token to send with the scan's requests"
	}
	session := &httpx.Session{Cookie: cookie, Headers: headers, Secrets: secrets, SendsTo: sendsTo(env, acct, authHosts), BrowserHeld: true}
	in := &signedIn{session: session, page: page, cookies: names,
		scripted: fields.Scripted, before: cookieMap(beforeHeader), landing: attempt.Location, gets: gets, sameSite: sameSite,
		adminLanding: adminLanding,
		codeSent:     attempt.CodeSent, codeSource: codeFrom, emailedCode: emailed}
	for i, r := range attempt.Requests {
		if r.Method != "GET" && cfg.Password != "" && (strings.Contains(r.Body, cfg.Password) ||
			strings.Contains(r.Body, url.QueryEscape(cfg.Password))) {
			in.request = &attempt.Requests[i]
			break
		}
	}
	return in, ""
}

// mergeCookie adds the cookies in extra to header, where header has none
// of the name.
func mergeCookie(header, extra string) string {
	have := cookieMap(header)
	for _, part := range strings.Split(extra, ";") {
		part = strings.TrimSpace(part)
		k, _, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			continue
		}
		if _, dup := have[k]; dup {
			continue
		}
		if header != "" {
			header += "; "
		}
		header += part
	}
	return header
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// recordPasswordURLs records the requests signing in put the password in
// the URL of, and the page it led to if its URL holds it, for http.urls.
func recordPasswordURLs(env *engine.Env, page *url.URL, attempt *browser.LoginAttempt, password string) {
	var out []facts.PasswordURL
	for _, r := range attempt.Requests {
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		if p := facts.PasswordParam(u, password); p != "" {
			out = append(out, facts.PasswordURL{Page: page, URL: u, Param: p, Request: true, Method: r.Method})
		}
	}
	if u, err := url.Parse(attempt.Location); err == nil && attempt.Location != "" {
		if p := facts.PasswordParam(u, password); p != "" {
			out = append(out, facts.PasswordURL{Page: page, URL: u, Param: p, Method: http.MethodGet})
		}
	}
	engine.Append(env.KB, facts.PasswordURLs, out...)
}

// rejected reports a sign-in request the server refused (401 or 403).
func rejected(reqs []browser.Request) bool {
	for _, r := range reqs {
		if r.Method != "GET" && (r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden) {
			return true
		}
	}
	return false
}

// findLoginPage loads the configured sign-in page, or the target and the
// usual sign-in paths, until one has a username and a password input.
func findLoginPage(ctx context.Context, env *engine.Env, tab *browser.Tab, configured string, passkey bool) (*url.URL, browser.LoginFields) {
	var candidates []*url.URL
	if configured != "" {
		u, err := env.Target.Parse(configured)
		if err != nil {
			return nil, browser.LoginFields{}
		}
		candidates = append(candidates, u)
	} else {
		candidates = append(candidates, env.Target)
		for _, p := range loginPaths {
			candidates = append(candidates, env.Target.ResolveReference(&url.URL{Path: p}))
		}
	}
	for i := 0; i < len(candidates); i++ {
		u := candidates[i]
		if ctx.Err() != nil {
			return nil, browser.LoginFields{}
		}
		if err := tab.Navigate(ctx, u.String()); err != nil {
			continue
		}
		// A username and a password, or a username step: at the page
		// given, or one that says it signs in (an email box on a home
		// page is a newsletter).
		f, err := tab.FindLogin()
		// A page before the site's own, asking where to open it.
		if err == nil && !f.Found && tab.PassInterstitial(ctx) {
			time.Sleep(time.Second) // the app's route, drawn by its script
			f, err = tab.FindLogin()
		}
		// A control that opens the form on the same page (a dialog).
		if err == nil && !f.Found && tab.PressLoginControl(ctx) {
			f, err = tab.FindLogin()
		}
		// A passkey sign-in: a passkey button, or a sign-in already done
		// (the page asked for the passkey as it loaded).
		if passkey && err == nil && (tab.HasPasskeyButton() || tab.PasskeyUsed() > 0) {
			loc, _ := browser.Evaluate[string](tab, "location.href")
			if p, err := url.Parse(loc); err == nil {
				return p, f
			}
			return u, f
		}
		if err == nil && f.Found && (f.Password || (f.Identifier && (configured != "" || f.SignIn))) {
			loc, _ := browser.Evaluate[string](tab, "location.href")
			if p, err := url.Parse(loc); err == nil {
				return p, f
			}
			return u, f
		}
		if i == 0 && configured == "" {
			// The target page's own sign-in links come before the guesses.
			var links []string
			if raw, err := browser.Evaluate[string](tab, signInLinks); err == nil && json.Unmarshal([]byte(raw), &links) == nil {
				var found []*url.URL
				for _, l := range links {
					if lu, err := url.Parse(l); err == nil {
						found = append(found, lu)
					}
				}
				candidates = append(append(append([]*url.URL{}, candidates[:1]...), found...), candidates[1:]...)
			}
		}
	}
	return nil, browser.LoginFields{}
}

// passkeySignIn signs in with the tab's passkey on the sign-in page: by its
// passkey button, or (with the account's user name) its username step,
// then the button if the next page has one. A page that asked for the
// passkey as it loaded has signed in already.
func passkeySignIn(ctx context.Context, tab *browser.Tab, page *url.URL, fields browser.LoginFields, user string) (*browser.LoginAttempt, string) {
	if tab.PasskeyUsed() > 0 {
		return tab.Attempt(), ""
	}
	var attempt *browser.LoginAttempt
	var err error
	switch {
	case tab.HasPasskeyButton():
		attempt, err = tab.ClickPasskey(ctx)
	case fields.Found && user != "":
		attempt, err = tab.SubmitLogin(ctx, user, "")
		if err == nil && tab.PasskeyUsed() == 0 && tab.HasPasskeyButton() {
			var next *browser.LoginAttempt
			if next, err = tab.ClickPasskey(ctx); err == nil {
				attempt.Then(next)
			}
		}
	default:
		return nil, "the sign-in page at " + page.String() + " asks for a username before the passkey; give passkey.user"
	}
	if err != nil {
		return nil, "signing in with the passkey at " + page.String() + " failed (" + err.Error() + ")"
	}
	if tab.PasskeyUsed() == 0 {
		return nil, "the sign-in page at " + page.String() + " never asked for the passkey"
	}
	return attempt, ""
}

// scriptSignIn replays the account's script (a Chrome Recorder recording,
// or steps) on tab, from the target page unless its first step navigates.
// The sign-in page is the first page it typed into, which the session
// guard watches redirects to.
func scriptSignIn(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account) (*browser.LoginAttempt, *url.URL, string) {
	sc := acct.Script
	if sc.FirstURL() == "" {
		if err := tab.Navigate(ctx, env.Target.String()); err != nil {
			return nil, nil, "the sign-in script could not open " + env.Target.String() + " (" + err.Error() + ")"
		}
	}
	var steps []browser.Step
	for _, st := range sc.StepList() {
		steps = append(steps, browser.Step{Type: st.Type, URL: st.URL, Selectors: st.Selectors, Value: st.Value, Key: st.Key,
			Expression: st.Expression, Timeout: st.Timeout})
	}
	resolve := func(raw string) string {
		if u, err := env.Target.Parse(raw); err == nil {
			return u.String()
		}
		return raw
	}
	expand := func(v string) (string, error) {
		return sc.Expand(v, func() (string, error) {
			key, ok := acct.TOTPKey()
			if !ok {
				return "", errors.New("${totp} needs the account's totp")
			}
			return currentCode(ctx, key)
		})
	}
	attempt, res, err := tab.RunSteps(ctx, steps, resolve, expand)
	if err != nil {
		return nil, nil, "the sign-in script failed at " + err.Error()
	}
	if len(res.Literal) > 0 {
		env.Note("the sign-in script types a password kept in the recording; replace it with ${password}, and give the account's password, " +
			"so the recording holds no secret")
		env.HTTP.AddSecrets(res.Literal...)
	}
	page := env.Target
	where := attempt.Filled[0]
	if len(attempt.Filled) > 1 {
		where = attempt.Filled[1]
	}
	if u, err := url.Parse(where); err == nil && u.Host != "" {
		// Without its query: an identity provider's carries one-time
		// values (state, nonce, a PKCE challenge).
		u.RawQuery, u.Fragment = "", ""
		page = u
	}
	return attempt, page, ""
}

// codeOverrideKey carries, in a context, the code a sign-in enters at a
// code prompt, chosen by the second factor's checks (a code used before,
// an old one, a wrong one) instead of the current one.
type codeOverrideKey struct{}

// withCode returns a context whose sign-ins enter the code f gives.
func withCode(ctx context.Context, f func(context.Context) (string, error)) context.Context {
	return context.WithValue(ctx, codeOverrideKey{}, f)
}

// attemptKey carries, in a context, where a sign-in leaves its attempt as
// it stands after the password: what the second factor's checks read at
// the prompt.
type attemptKey struct{}

// refusalKey carries, in a context, where a sign-in leaves the text of the
// page that refused its code.
type refusalKey struct{}

// recoveryKey marks, in a context, a sign-in whose chosen code is a
// recovery code: the code prompt's link to enter one is pressed first.
type recoveryKey struct{}

// codeRefused is what a sign-in's problem says when the code was refused.
const codeRefused = "the one-time code was refused"

// codeSource returns where a one-time code for acct comes from: its
// authenticator (totp), or, with an inbox, the email the site sends it
// (waited for since mark, to the account's address). nil when neither.
func codeSource(env *engine.Env, acct *auth.Account, mark *inbox.Mark) (func(context.Context) (string, error), string) {
	if key, ok := acct.TOTPKey(); ok {
		return func(ctx context.Context) (string, error) { return currentCode(ctx, key) }, "totp"
	}
	in, email := env.Settings.Inbox, acct.EmailOf()
	if in == nil || email == "" || mark == nil {
		return nil, ""
	}
	return func(ctx context.Context) (string, error) {
		m, err := in.WaitFor(ctx, *mark, email)
		if err != nil {
			return "", fmt.Errorf("no email with a code reached %s: %w", email, err)
		}
		code := m.Code()
		if code == "" {
			return "", fmt.Errorf("the email to %s (%q) had no code yawast could tell", email, m.Subject)
		}
		return code, nil
	}, "email"
}

// magicLinkSignIn signs acct in by email: it gives the sign-in page the
// account's address, then follows the link the site emails (on the
// target's host) or, when the page asks for a code instead, leaves the
// code step to read it from the email. Following the link must start a
// session (set or change a cookie, or bring a bearer token): an expired
// link's page, with no password input, would otherwise pass for signed in.
func magicLinkSignIn(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account, page *url.URL, mark *inbox.Mark) (*browser.LoginAttempt, string) {
	in, email := env.Settings.Inbox, acct.MagicLink.Email
	if in == nil || mark == nil {
		return nil, "signing in by email needs the inbox, which could not be read (see the debug log)"
	}
	attempt, err := tab.SubmitLogin(ctx, email, "")
	if err != nil {
		return nil, "giving " + page.String() + " the address " + email + " failed (" + err.Error() + ")"
	}
	if attempt.CodeAsked {
		return attempt, "" // a code instead of a link: the code step reads it from the email
	}
	m, err := in.WaitFor(ctx, *mark, email)
	if err != nil {
		return nil, "no email with a sign-in link reached " + email + " after " + page.String() + " was given it (" + err.Error() + ")"
	}
	links := m.Links(env.Target.Hostname())
	if len(links) == 0 {
		return nil, "the email to " + email + " (\"" + m.Subject + "\") has no link to " + env.Target.Hostname()
	}
	link := links[0]
	// The link signs in as the account: redacted like a password.
	secrets := []string{link}
	if u, err := url.Parse(link); err == nil {
		for _, vs := range u.Query() {
			for _, v := range vs {
				if len(v) >= 8 {
					secrets = append(secrets, v)
				}
			}
		}
	}
	env.HTTP.AddSecrets(secrets...)
	before, _, _ := tab.Cookies(env.Target)
	if err := tab.Navigate(ctx, link); err != nil {
		return nil, "following the emailed sign-in link failed (" + err.Error() + ")"
	}
	next := tab.Attempt()
	attempt.Then(next)
	after, _, _ := tab.Cookies(env.Target)
	bearer := slices.ContainsFunc(next.Requests, func(r browser.Request) bool {
		for k, v := range r.Headers {
			if strings.EqualFold(k, "Authorization") && v != "" {
				return true
			}
		}
		return false
	})
	if after == before && !bearer && !next.CodeAsked {
		return nil, "following the link emailed to " + email + " didn't start a session (an expired link, or not a sign-in link)"
	}
	return attempt, ""
}

// signInAdmin signs in on the administration's own sign-in page, after the
// site's, and returns the page it led to, or "" when it didn't sign in.
func signInAdmin(ctx context.Context, env *engine.Env, tab *browser.Tab, adminURL, user, password string) string {
	u, err := env.Target.Parse(adminURL)
	if err != nil || tab.Navigate(ctx, u.String()) != nil {
		return ""
	}
	f, err := tab.FindLogin()
	if err != nil || !f.Found || !f.Password {
		// Already in: the site's session counts there too.
		loc, _ := browser.Evaluate[string](tab, "location.href")
		return loc
	}
	at, err := tab.SubmitLogin(ctx, user, password)
	if err != nil || at == nil || !at.SignedIn() || rejected(at.Final()) {
		env.Note("signing in to the administration at " + u.String() + " as " + user + " did not succeed; it was tested as the " +
			"site's session sees it")
		return ""
	}
	env.Log.Debug("signed in to the administration", "page", u.String(), "location", at.Location)
	return at.Location
}
