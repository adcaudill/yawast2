package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleOtherWayIn = "auth.mfa.other-way-in"

// apiSignIns are the usual paths of an API's own sign-in, which may give a
// session for the password alone.
var apiSignIns = []string{"/api/login", "/api/auth/login", "/api/v1/login", "/api/v1/auth/login", "/api/token", "/api/auth/token",
	"/api/v1/token", "/api/session", "/api/sessions", "/api/authenticate", "/auth/token", "/rest/user/login"}

// apiSignInPath is one the crawl or an API description showed.
var apiSignInPath = regexp.MustCompile(`(?i)/(login|log-in|signin|sign-in|authenticate|token|sessions?)/?$`)

// testWaysIn tries the account's password, with no code, where the sign-in
// page isn't what asks: HTTP Basic on pages and API calls, an API's own
// sign-in, the OAuth password grant, XML-RPC, and an emailed sign-in link.
// The first that gets in is reported for each.
func (t *totpTester) testWaysIn(ctx context.Context, full *signedIn) {
	pages := privatePages(ctx, t.env, full)
	for _, way := range []func(context.Context, *signedIn, []privatePage){t.basicWayIn, t.apiWayIn, t.grantWayIn, t.xmlrpcWayIn, t.emailWayIn} {
		if ctx.Err() == nil {
			way(ctx, full, pages)
		}
	}
}

func (t *totpTester) emitWayIn(key, method, at string, ex *httpx.Exchange, how string) {
	ev := finding.Evidence{}
	if ex != nil {
		ev = ex.Evidence()
	}
	ev.Data = map[string]string{"account": t.acct.Name, "how": how}
	t.env.Emit(finding.Finding{RuleID: ruleOtherWayIn, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: at, Method: method}, Key: key, Evidence: ev})
}

// logins are the names the account signs in by.
func (t *totpTester) logins() []string {
	var out []string
	for _, n := range []string{t.acct.User(), t.acct.EmailOf(), t.acct.Username} {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// names reports whether a page or an API's answer names the account.
func (t *totpTester) names(ex *httpx.Exchange) bool {
	body := bytes.ToLower(ex.Body)
	return slices.ContainsFunc(t.logins(), func(n string) bool {
		return len(n) >= 5 && bytes.Contains(body, []byte(strings.ToLower(n)))
	})
}

// opens returns an answer that shows s signed in as the account: a page of
// pages as the signed-in session gets it, or the account's own details
// from an API that refuses a visitor.
func (t *totpTester) opens(ctx context.Context, s *httpx.Session, pages []privatePage) *httpx.Exchange {
	if ex := reached(ctx, t.env, pages, s); ex != nil {
		return ex
	}
	for _, p := range whoAmIPaths {
		u, err := t.env.Target.Parse(p)
		if err != nil {
			continue
		}
		ex, err := t.env.HTTP.Get(httpx.WithSession(ctx, s), u.String())
		if err != nil || ex.Response.StatusCode != http.StatusOK || asksAgain(ex) || !t.names(ex) {
			continue
		}
		if n, err := t.env.HTTP.Get(httpx.WithSession(ctx, nil), u.String()); err == nil && !t.names(n) {
			return ex
		}
	}
	return nil
}

func (t *totpTester) basicWayIn(ctx context.Context, _ *signedIn, pages []privatePage) {
	session := func(user, password string) *httpx.Session {
		v := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
		return &httpx.Session{Headers: http.Header{"Authorization": {v}}, Secrets: []string{v, strings.TrimPrefix(v, "Basic ")}}
	}
	for _, user := range t.logins() {
		ex := t.opens(ctx, session(user, t.acct.Password()), pages)
		if ex == nil {
			continue
		}
		// A page that answers any credentials the same isn't checking them.
		if t.opens(ctx, session(user, randomPassword()), []privatePage{{url: ex.Request.URL.String(), full: ex}}) != nil {
			return
		}
		u := ex.Request.URL.String()
		t.emitWayIn("basic", http.MethodGet, u, ex, "the account's username and password, sent as HTTP Basic to "+u+
			", were enough: no code was asked for, where the sign-in page asks for one")
		return
	}
}

func (t *totpTester) apiWayIn(ctx context.Context, full *signedIn, pages []privatePage) {
	var urls []string
	add := func(u *url.URL) {
		if u != nil && strings.EqualFold(u.Host, t.env.Target.Host) && !slices.Contains(urls, u.String()) && len(urls) < 20 {
			urls = append(urls, u.String())
		}
	}
	for _, r := range engine.Slice(t.env.KB, facts.APIRequests) {
		if u, err := url.Parse(r.URL); err == nil && r.Method == http.MethodPost && apiSignInPath.MatchString(u.Path) {
			add(u)
		}
	}
	for _, p := range apiSignIns {
		u, _ := t.env.Target.Parse(p)
		add(u)
	}
	fields := map[string]string{"username": t.acct.User(), "login": t.acct.User(), "password": t.acct.Password()}
	if e := t.acct.EmailOf(); e != "" {
		fields["email"] = e
	}
	body, _ := json.Marshal(fields)
	for _, u := range urls {
		if ctx.Err() != nil {
			return
		}
		if full.request != nil && strings.TrimRight(full.request.URL, "/") == strings.TrimRight(u, "/") {
			continue // the sign-in page's own: auth.mfa-bypass judges what it gives
		}
		h := &browser.Held{Method: http.MethodPost, URL: u, Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}}
		ex, sessions, err := sendHeld(ctx, t.env, h, u, "", body)
		if err != nil || ex.Response.StatusCode >= 300 {
			continue
		}
		for _, s := range sessions {
			if s.Cookie == "" && s.Headers.Get("Authorization") == "" {
				continue
			}
			if got := t.opens(ctx, s, pages); got != nil {
				t.emitWayIn("api", http.MethodPost, u, got, "the API's sign-in at "+u+" took the password alone: the session or token it gave "+
					"reached "+got.Request.URL.String()+" signed in, with no code asked for")
				return
			}
		}
	}
}

// oauthClients finds the OAuth authorization requests the scan saw: their
// endpoint, by client.
func oauthClients(env *engine.Env) map[string]*url.URL {
	out := map[string]*url.URL{}
	add := func(raw string) {
		u, err := url.Parse(html.UnescapeString(raw))
		if err == nil && strings.EqualFold(u.Hostname(), env.Target.Hostname()) && len(out) < 4 {
			if id := u.Query().Get("client_id"); id != "" && out[id] == nil {
				out[id] = u
			}
		}
	}
	for _, ex := range env.HTTP.Redirects() {
		if u, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location")); err == nil {
			add(u.String())
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		add(ex.Request.URL.String())
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		add(r.URL)
	}
	return out
}

// grantWayIn asks the site's own OAuth token endpoint for a token with the
// password grant, for each client the scan saw.
func (t *totpTester) grantWayIn(ctx context.Context, full *signedIn, _ []privatePage) {
	clients := oauthClients(t.env)
	if full.page != nil {
		if id := full.page.Query().Get("client_id"); id != "" {
			clients[id] = full.page
		}
	}
	for id, at := range clients {
		base, _, _ := strings.Cut(at.Path, "/protocol/openid-connect/") // Keycloak's, by realm
		if base == at.Path {
			base = ""
		}
		var endpoint string
		for _, p := range []string{base + "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
			u := *at
			u.Path, u.RawQuery, u.Fragment = p, "", ""
			ex, err := t.env.HTTP.Get(httpx.WithSession(ctx, nil), u.String())
			var m struct {
				Token string `json:"token_endpoint"`
			}
			if err == nil && ex.Response.StatusCode == http.StatusOK && json.Unmarshal(ex.Body, &m) == nil && m.Token != "" {
				endpoint = m.Token
				break
			}
		}
		// The password goes to the target's host, and no other.
		if u, err := url.Parse(endpoint); err != nil || !strings.EqualFold(u.Host, t.env.Target.Host) {
			continue
		}
		form := url.Values{"grant_type": {"password"}, "client_id": {id}, "username": {t.acct.User()}, "password": {t.acct.Password()}}
		h := &browser.Held{Method: http.MethodPost, URL: endpoint, Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}}
		ex, _, err := sendHeld(ctx, t.env, h, endpoint, "", []byte(form.Encode()))
		var tok struct {
			Access string `json:"access_token"`
		}
		if err != nil || ex.Response.StatusCode != http.StatusOK || json.Unmarshal(ex.Body, &tok) != nil || tok.Access == "" {
			continue
		}
		t.env.HTTP.AddSecrets(tok.Access)
		t.emitWayIn("password-grant", http.MethodPost, endpoint, ex, "the OAuth token endpoint gave client "+id+" an access token for the account's "+
			"username and password (the password grant), without the code the sign-in page asks for")
		return
	}
}

// xmlrpcWayIn asks WordPress's XML-RPC for the account's blogs, a call that
// only reads, with its password.
func (t *totpTester) xmlrpcWayIn(ctx context.Context, _ *signedIn, _ []privatePage) {
	u, err := t.env.Target.Parse("/xmlrpc.php")
	if err != nil {
		return
	}
	esc := html.EscapeString
	for _, user := range t.logins() {
		body := `<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>` + esc(user) +
			`</string></value></param><param><value><string>` + esc(t.acct.Password()) + `</string></value></param></params></methodCall>`
		h := &browser.Held{Method: http.MethodPost, URL: u.String(), Header: http.Header{"Content-Type": {"text/xml"}}}
		ex, _, err := sendHeld(ctx, t.env, h, u.String(), "", []byte(body))
		if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("<methodResponse")) {
			return
		}
		if bytes.Contains(ex.Body, []byte("<fault>")) || !bytes.Contains(ex.Body, []byte("xmlrpc")) || !bytes.Contains(ex.Body, []byte("blogid")) {
			continue
		}
		t.emitWayIn("xml-rpc", http.MethodPost, u.String(), ex, "XML-RPC's wp.getUsersBlogs answered the account's username and password, without the "+
			"code the sign-in page asks for: its other methods write posts and upload files")
		return
	}
}

// emailWayIn signs in by an emailed link, where the sign-in page links to
// that: signed in without the code, the mailbox alone gets in.
func (t *totpTester) emailWayIn(ctx context.Context, full *signedIn, _ []privatePage) {
	if t.env.Settings.Inbox == nil || t.acct.EmailOf() == "" || full.page == nil || t.o == nil {
		return
	}
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	if tab.Navigate(ctx, full.page.String()) != nil {
		return
	}
	href, _ := browser.Evaluate[string](tab, `(() => { const a = Array.from(document.querySelectorAll('a[href]')).find(a =>
    /(magic|sign-?in|log-?in|one.?time) link|(sign|log) ?in (with|by|via|using) (an? )?(e-?mail|link)|e-?mail me a|passwordless|without a password/i.test(a.textContent || '') ||
    /magic|passwordless/i.test(a.getAttribute('href'))); return a ? a.href : ''; })()`)
	u, err := url.Parse(href)
	if href == "" || err != nil || !strings.EqualFold(u.Host, t.env.Target.Host) {
		return
	}
	acct := &auth.Account{Name: t.acct.Name, Email: t.acct.EmailOf(), Registered: true, MagicLink: &auth.MagicLink{Email: t.acct.EmailOf(), URL: u.String()}}
	asked := false
	again, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer again.Close()
	var in *signedIn
	// A code asked for before the link is followed is the emailed way's
	// own; after it, the second factor. Either way it isn't signed in.
	in, problem := signInWith(withCode(ctx, func(context.Context) (string, error) {
		asked = true
		return "", errAtPrompt
	}), t.env, again, acct, acct.User(), "", false)
	if problem != "" || asked || in == nil {
		return
	}
	ex, err := t.o.get(ctx, t.env, in.session)
	if err != nil || !t.o.isSignedIn(ex) {
		return
	}
	t.emitWayIn("email-link", http.MethodPost, u.String(), ex, "a sign-in link the site emailed signed in without the authenticator's code: "+
		"whoever reads the mailbox gets in, with neither the password nor the code")
}
