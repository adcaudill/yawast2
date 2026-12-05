package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Login{}) }

// loginPaths are tried, after the target page, when no sign-in page is
// configured.
var loginPaths = []string{"/login", "/signin", "/sign-in", "/log-in", "/user/login", "/users/sign_in", "/account/login",
	"/accounts/login", "/auth/login", "/admin/login", "/wp-login.php"}

// Login signs in with the configured account (--login-user, --login-password)
// before the crawl, through the headless browser, so HTML forms and
// script-driven sign-ins both work. The session it gets (cookies, and the
// bearer token the app sends, if any) goes with every later request, and
// the browser's tabs share it. Secrets are redacted from evidence. When the
// sign-in fails, the scan continues unauthenticated, with a note.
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
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); the scan is unauthenticated")
		return nil
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })

	page, fields := findLoginPage(ctx, env, tab, cfg.URL)
	if page == nil {
		where := "the target page or the usual sign-in paths"
		if cfg.URL != "" {
			where = cfg.URL
		}
		env.Note("no sign-in form (a username and a password input) found at " + where + " (set --login-url); the scan is unauthenticated")
		return nil
	}
	attempt, err := tab.SubmitLogin(ctx, cfg.User, cfg.Password)
	if err != nil {
		env.Note("signing in at " + page.String() + " failed (" + err.Error() + "); the scan is unauthenticated")
		return nil
	}
	if !attempt.PasswordGone || rejected(attempt.Requests) {
		env.Note("signing in at " + page.String() + " as " + cfg.User + " did not succeed (the sign-in form is still shown, " +
			"or the server refused it); check the credentials. The scan is unauthenticated")
		return nil
	}

	// The session: the browser's cookies for the target, and the bearer
	// token the app's own requests carry (single-page apps keep it in
	// storage, not cookies).
	cookie, names, err := tab.Cookies(env.Target)
	if err != nil {
		env.Log.Debug("reading cookies", "err", err)
	}
	headers := http.Header{}
	_ = tab.Navigate(ctx, env.Target.String())
	for _, req := range append(attempt.Requests, tab.Requests()...) {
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
		env.Note("signed in at " + page.String() + ", but found no session cookie or token to send with the scan's " +
			"requests; the scan is unauthenticated")
		return nil
	}
	env.HTTP.SetSession(&httpx.Session{Cookie: cookie, Headers: headers, Secrets: secrets})
	engine.Set(env.KB, facts.Session, facts.SessionInfo{LoginURL: page, User: cfg.User})

	data := map[string]string{"user": cfg.User, "cookies": strings.Join(names, ", "), "scripted": boolString(fields.Scripted)}
	if a := headers.Get("Authorization"); a != "" {
		scheme, _, _ := strings.Cut(a, " ")
		data["authorization"] = scheme
	}
	env.Observe(finding.Observation{Kind: "auth.session", Subject: page.String(), Value: "signed in", Data: data})
	return nil
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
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
	for _, u := range candidates {
		if ctx.Err() != nil {
			return nil, browser.LoginFields{}
		}
		if err := tab.Navigate(ctx, u.String()); err != nil {
			continue
		}
		if f, err := tab.FindLogin(); err == nil && f.Found && f.Password {
			loc, _ := browser.Evaluate[string](tab, "location.href")
			if p, err := url.Parse(loc); err == nil {
				return p, f
			}
			return u, f
		}
	}
	return nil, browser.LoginFields{}
}
