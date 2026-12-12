package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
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

// Login signs in with the configured account (--login-user, --login-password)
// before the crawl, through the headless browser, so HTML forms and
// script-driven sign-ins both work. The session it gets (cookies, and the
// bearer token the app sends, if any) goes with every later request, and
// the browser's tabs share it. Secrets are redacted from evidence. When the
// sign-in fails, the scan continues unauthenticated, with a note. The
// session is watched for the rest of the scan (httpx.SessionGuard): when it
// is lost, yawast signs in again and retries the request.
type Login struct{}

func (Login) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.login",
		Name: "Sign in (authenticated scan)",
		Description: "Signs in with the configured account through the headless browser, and sends the session with " +
			"every request (--login-user, --login-password, --login-url).",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"auth", "browser"},
		Observes:      []string{"auth.session"},
	}
}

func (Login) Run(ctx context.Context, env *engine.Env) error {
	cfg := env.Settings.Login
	if cfg == nil || cfg.User == "" {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("signing in needs Chrome or Chromium (set --browser); the scan is unauthenticated")
		return nil
	}
	in, problem := signIn(ctx, env, pool, false)
	if problem != "" {
		env.Note(problem + "; the scan is unauthenticated")
		return nil
	}
	env.HTTP.SetSession(in.session)
	info := facts.SessionInfo{LoginURL: in.page, User: cfg.User, Cookie: in.session.Cookie, SameSite: in.sameSite}
	if u, err := url.Parse(in.landing); err == nil && in.landing != "" && strings.EqualFold(u.Host, env.Target.Host) {
		// Without a query that holds the password (a sign-in sent by GET
		// lands on its own URL): crawled, it would sign in again.
		if cfg.Password != "" && (strings.Contains(u.RawQuery, cfg.Password) || strings.Contains(u.RawQuery, url.QueryEscape(cfg.Password))) {
			u.RawQuery = ""
		}
		info.Landing = u
	}
	engine.Set(env.KB, facts.Session, info)

	// Watch the session, and sign in again when it is lost.
	guard := &httpx.SessionGuard{LoginPath: in.page.Path, CookieNames: in.cookies, LoggedIn: cfg.LoggedIn, LoggedOut: cfg.LoggedOut,
		Restore: func(ctx context.Context) (*httpx.Session, error) {
			pool, done := env.Browser()
			defer done()
			again, problem := signIn(ctx, env, pool, true)
			if problem != "" {
				return nil, errors.New(problem)
			}
			return again.session, nil
		}}
	if cfg.CheckURL != "" {
		if u, err := env.Target.Parse(cfg.CheckURL); err == nil {
			guard.CheckURL = u.String()
		}
	} else {
		guard.CheckURL = inferCheckURL(ctx, env, in)
		env.Log.Debug("a lost session is confirmed at", "url", guard.CheckURL)
	}
	env.HTTP.SetSessionGuard(guard)
	// Signed in, perhaps as an administrator: the administration area's
	// forms aren't sent (see facts.AdminArea), whichever check asks.
	if !env.Settings.Destructive {
		env.HTTP.AddHarmful(func(method string, u *url.URL) bool {
			_, in := facts.InAdminArea(env, method, u)
			return in
		})
	}

	data := map[string]string{"user": cfg.User, "cookies": strings.Join(in.cookies, ", "), "scripted": boolString(in.scripted)}
	if a := in.session.Headers.Get("Authorization"); a != "" {
		scheme, _, _ := strings.Cut(a, " ")
		data["authorization"] = scheme
	}
	env.Observe(finding.Observation{Kind: "auth.session", Subject: in.page.String(), Value: "signed in", Data: data})
	return nil
}

// inferCheckURL returns a page that shows whether the session is still
// good, for the session guard to confirm a suspected loss with (a 401 from
// an API that checks a token of its own, DVWA's check_token, isn't the
// scan's session ending): the page signing in led to, or one of the API
// requests the app made once signed in (a single-page app lands on a page
// anyone may see), that answers with the session and, without it, sends
// the browser to sign in (or is a 401 or 403). "" when none does.
func inferCheckURL(ctx context.Context, env *engine.Env, in *signedIn) string {
	for _, raw := range append([]string{in.landing}, in.gets...) {
		if u := checkCandidate(ctx, env, in, raw); u != "" {
			return u
		}
	}
	// A landing page anyone may see (a store's home: nopCommerce): the
	// account's pages it links to, named like one ("My
	// account", /customer/info, /Admin), and none that would do harm (Log
	// out).
	for _, raw := range accountLinks(ctx, env, in) {
		if u := checkCandidate(ctx, env, in, raw); u != "" {
			return u
		}
	}
	return ""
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
// without it, sends the browser to sign in or is a 401 or 403.
func checkCandidate(ctx context.Context, env *engine.Env, in *signedIn, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || !strings.EqualFold(u.Host, env.Target.Host) || u.Path == in.page.Path {
		return ""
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
		return ""
	}
	anon := get(httpx.Anonymous(ctx))
	if anon == nil {
		return ""
	}
	switch s := anon.Response.StatusCode; {
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return u.String()
	case s >= 300 && s < 400:
		if loc, err := u.Parse(anon.Response.Header.Get("Location")); err == nil && loc.Path == in.page.Path {
			return u.String()
		}
	}
	return ""
}

// signedIn is a session from signing in.
type signedIn struct {
	session  *httpx.Session
	page     *url.URL // the sign-in page
	cookies  []string // the session's cookie names
	scripted bool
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
}

// signIn signs in through the browser, returning the session, or why it
// failed.
//
// fresh signs in from a browser context of its own, then gives the other
// tabs its cookies. Until the sign-in is done, the scan's requests and
// the other tabs' page loads are signed out, and on a site that keeps the
// sign-in form's token in the session and replaces it each time the form
// is shown (DVWA: a signed-out page load redirects to login.php), any
// that shared the new session would replace the token between loading the
// form and sending it.
func signIn(ctx context.Context, env *engine.Env, pool *browser.Pool, fresh bool) (*signedIn, string) {
	if !fresh {
		tab, err := pool.NewTab(ctx, nil)
		if err != nil {
			return nil, "the headless browser could not start (" + err.Error() + ")"
		}
		defer tab.Close()
		return signInTab(ctx, env, tab)
	}
	// Up to three attempts, each in a new context: a sign-in that worked
	// at the start of the scan and fails now was most likely refused for
	// the moment, not for its credentials.
	var in *signedIn
	problem := ""
	for attempt := range 3 {
		if ctx.Err() != nil {
			break
		}
		tab, err := pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return nil, "the headless browser could not start (" + err.Error() + ")"
		}
		in, problem = signInTab(ctx, env, tab)
		if problem != "" {
			tab.Close()
			env.Log.Debug("signing in again failed", "attempt", attempt+1, "problem", problem)
			continue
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

// signInTab signs in on tab, which stays signed in.
func signInTab(ctx context.Context, env *engine.Env, tab *browser.Tab) (*signedIn, string) {
	return signInAs(ctx, env, tab, env.Settings.Login.User, true)
}

// signInAs signs in on tab with the configured password and the username
// given; record says to record where the password went (once is enough).
func signInAs(ctx context.Context, env *engine.Env, tab *browser.Tab, user string, record bool) (*signedIn, string) {
	return signInWith(ctx, env, tab, user, env.Settings.Login.Password, record)
}

// signInWith signs in on tab as user with password, at the configured
// sign-in page (or one found).
func signInWith(ctx context.Context, env *engine.Env, tab *browser.Tab, user, password string, record bool) (*signedIn, string) {
	cfg := *env.Settings.Login
	cfg.Password = password
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })

	page, fields := findLoginPage(ctx, env, tab, cfg.URL)
	if page == nil {
		where := "the target page or the usual sign-in paths"
		if cfg.URL != "" {
			where = cfg.URL
		}
		return nil, "no sign-in form (a username and a password input, or a username step) found at " + where + " (set --login-url)"
	}
	beforeHeader, _, _ := tab.Cookies(env.Target)
	attempt, err := tab.SubmitLogin(ctx, user, cfg.Password)
	if err != nil {
		return nil, "signing in at " + page.String() + " failed (" + err.Error() + ")"
	}
	if record {
		recordPasswordURLs(env, page, attempt, cfg.Password)
	}
	if !attempt.PasswordSent && cfg.Password != "" {
		return nil, "signing in at " + page.String() + " as " + user + " did not succeed (the username step didn't lead to " +
			"a password input); check the username"
	}
	// Signed in: the password input is gone, or the browser went on to
	// another page that isn't a sign-in form again (MantisBT sends an
	// administrator with the default password to a page asking for a new
	// one, with two password inputs); and nothing was refused.
	if !attempt.SignedIn() || rejected(attempt.Requests) {
		var sent []string
		for _, r := range attempt.Requests {
			sent = append(sent, r.Method+" "+r.URL+" "+strconv.Itoa(r.Status))
		}
		// What the page says (DVWA: "CSRF token is incorrect"), not the
		// requests' bodies, which hold the password.
		text, _ := browser.Evaluate[string](tab, "document.body ? document.body.innerText.slice(0, 300) : ''")
		env.Log.Debug("sign-in refused", "page", page.String(), "location", attempt.Location, "password_gone", attempt.PasswordGone,
			"sign_in_shown", attempt.SignInShown, "asked_again", attempt.AskedAgain, "requests", strings.Join(sent, ", "), "text", text)
		return nil, "signing in at " + page.String() + " as " + user + " did not succeed (the sign-in form is still shown, " +
			"or the server refused it); check the credentials"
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
	for _, req := range append(attempt.Requests, after...) {
		for k, v := range req.Headers {
			if strings.EqualFold(k, "Authorization") && v != "" {
				headers.Set("Authorization", v)
			}
		}
	}
	secrets := []string{cfg.Password}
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
	in := &signedIn{session: &httpx.Session{Cookie: cookie, Headers: headers, Secrets: secrets}, page: page, cookies: names,
		scripted: fields.Scripted, before: cookieMap(beforeHeader), landing: attempt.Location, gets: gets, sameSite: sameSite}
	for i, r := range attempt.Requests {
		if r.Method != "GET" && cfg.Password != "" && (strings.Contains(r.Body, cfg.Password) ||
			strings.Contains(r.Body, url.QueryEscape(cfg.Password))) {
			in.request = &attempt.Requests[i]
			break
		}
	}
	return in, ""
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
func findLoginPage(ctx context.Context, env *engine.Env, tab *browser.Tab, configured string) (*url.URL, browser.LoginFields) {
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
		if f, err := tab.FindLogin(); err == nil && f.Found && (f.Password || (f.Identifier && (configured != "" || f.SignIn))) {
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
