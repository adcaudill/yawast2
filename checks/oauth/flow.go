package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(FlowCheck{}) }

const (
	ruleCodeReuse      = "auth.oauth.code-reuse"
	ruleStateUnchecked = "auth.oauth.state-unchecked"
	ruleCodeInjection  = "auth.oauth.code-injection"
	rulePKCENotChecked = "auth.oauth.pkce-not-enforced"
)

// maxFlowTests bounds the flows tested end to end.
const maxFlowTests = 2

// FlowCheck runs the site's OAuth flows end to end with the scan's account
// (one that signs in through the provider), holding the provider's
// redirect back to the client (the callback, with its code) in the
// browser, and sending it on changed:
//
//   - the same callback twice: the code exchanged twice;
//   - the callback with another state: the client doesn't check it;
//   - one session's code in another session's callback (with that
//     session's own state): the code isn't bound to the session that asked
//     for it (what PKCE prevents).
//
// For a public client (one the token endpoint serves without a secret),
// it also exchanges codes itself: one asked for with a PKCE challenge,
// without the verifier; and the same code twice.
type FlowCheck struct{}

func (FlowCheck) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.oauth-flow",
		Name: "OAuth flows end to end",
		Description: "Signs in through the site's OAuth flows with the scan's account, holds the provider's redirect back " +
			"to the client, and sends it twice, with another state, and into another session; for public clients, " +
			"exchanges codes without the PKCE verifier and twice. Needs an account that signs in through the provider.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth", "oauth", "browser"},
		Rules:         []string{ruleCodeReuse, ruleStateUnchecked, ruleCodeInjection, rulePKCENotChecked},
	}
}

func (FlowCheck) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil || acct.Form == nil {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	flows := engine.Slice(env.KB, facts.OAuthFlows)
	// A single-page app builds its authorization request in script: the
	// requests the browser makes loading the site and its sign-in page.
	flows = append(flows, browserFlows(ctx, env, pool, acct, flows)...)
	if len(flows) == 0 {
		return nil
	}
	for i, f := range flows {
		if i >= maxFlowTests || ctx.Err() != nil {
			break
		}
		t := &flowTester{env: env, pool: pool, acct: acct, f: f}
		t.run(ctx)
	}
	return nil
}

type flowTester struct {
	env    *engine.Env
	pool   *browser.Pool
	acct   *auth.Account
	f      facts.OAuthFlow
	tab    *browser.Tab // signed in at the provider after the first flow
	home   string       // the client's page that tells signed in from not
	anon   *inject.Comparer
	anonEx *httpx.Exchange
}

func (t *flowTester) run(ctx context.Context) {
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	t.tab = tab
	t.providerTests(ctx)
	if !t.setUpJudge(ctx) {
		return
	}
	t.clientTests(ctx)
}

// callback is a redirect back to the client, held.
type callback struct {
	url    *url.URL
	cookie string // the browser's cookies for the client
}

var errNoCallback = errors.New("no redirect back to the client with a code")

// isCallback reports whether a request is the provider's redirect to the
// flow's redirect URI with a code.
func (t *flowTester) isCallback(o browser.Outbound) bool {
	u, err := url.Parse(o.URL)
	r, err2 := url.Parse(t.f.RedirectURI)
	if err != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host) && u.Path == r.Path && u.Query().Get("code") != ""
}

// hold loads start in the tab (signing in at the provider if it asks) and
// holds the redirect back to the client.
func (t *flowTester) hold(ctx context.Context, start string) (*callback, error) {
	h, err := t.tab.HoldSubmit(ctx, func() error {
		_ = t.tab.Navigate(ctx, start)
		if lf, err := t.tab.FindLogin(); err == nil && lf.Found && lf.Password {
			if _, err := t.tab.SubmitLogin(ctx, t.acct.User(), t.acct.Password()); err != nil {
				return err
			}
		}
		return nil
	}, t.isCallback, 30*time.Second)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(h.URL)
	if err != nil {
		return nil, err
	}
	return &callback{url: u, cookie: h.Cookie}, nil
}

// replay sends a callback to the client with cookie, following its
// redirects on the client's host, and returns the cookies it ends with.
func (t *flowTester) replay(ctx context.Context, u *url.URL, cookie string) (string, *httpx.Exchange) {
	jar := parseCookies(cookie)
	cur := u
	var last *httpx.Exchange
	for range maxHops {
		req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, cur.String(), nil)
		if err != nil {
			break
		}
		if c := joinCookies(jar); c != "" {
			req.Header.Set("Cookie", c)
		}
		ex, err := t.env.HTTP.Do(req)
		if err != nil {
			break
		}
		last = ex
		for _, c := range ex.Response.Cookies() {
			if c.MaxAge < 0 || c.Value == "" {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c.Value
			}
		}
		loc := ex.Response.Header.Get("Location")
		if ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 || loc == "" {
			break
		}
		next, err := cur.Parse(loc)
		if err != nil || !strings.EqualFold(next.Host, u.Host) {
			break
		}
		cur = next
	}
	return joinCookies(jar), last
}

func parseCookies(h string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(h, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			m[k] = v
		}
	}
	return m
}

func joinCookies(m map[string]string) string {
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

var passwordField = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

// signedIn reports whether cookie is signed in at the client: its page
// differs from what a visitor without cookies gets, and asks for no
// password.
func (t *flowTester) signedIn(ctx context.Context, cookie string) bool {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, t.home, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Cookie", cookie)
	ex, err := t.env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode >= 400 || passwordField.Match(ex.Body) {
		return false
	}
	return !t.anon.Same(ex, t.anonEx)
}

// setUpJudge learns what a visitor without cookies sees on the client's
// home page, and checks that a callback let through signs in there.
func (t *flowTester) setUpJudge(ctx context.Context) bool {
	r, err := url.Parse(t.f.RedirectURI)
	if err != nil {
		return false
	}
	t.home = r.Scheme + "://" + r.Host + "/"
	if t.env.Target != nil && strings.EqualFold(t.env.Target.Host, r.Host) {
		t.home = t.env.Target.String()
	}
	a, err1 := getAnon(ctx, t.env, t.home)
	b, err2 := getAnon(ctx, t.env, t.home)
	if err1 != nil || err2 != nil {
		return false
	}
	t.anon, t.anonEx = inject.NewComparer(a, b), a
	cb, err := t.hold(ctx, t.f.Start)
	if err != nil {
		t.env.Note("OAuth flow " + t.f.ClientID + " not tested end to end: " + firstErr(err, errNoCallback).Error())
		return false
	}
	// The cookies before the callback mustn't be signed in already (a
	// client on the provider's own host shares its session cookies; a
	// single-page app signs in in script, not by its callback).
	if t.signedIn(ctx, cb.cookie) {
		t.env.Note("OAuth flow " + t.f.ClientID + " not tested end to end: the browser's cookies look signed in at " + t.home +
			" before the callback, so what the callback does can't be told")
		return false
	}
	cookie, _ := t.replay(ctx, cb.url, cb.cookie)
	if !t.signedIn(ctx, cookie) {
		t.env.Note("OAuth flow " + t.f.ClientID + " not tested end to end: its own callback, sent on, didn't tell signed in from not at " + t.home)
		return false
	}
	return true
}

func firstErr(err, fallback error) error {
	if errors.Is(err, browser.ErrNotSent) {
		return fallback
	}
	return err
}

func (t *flowTester) loc() finding.Location {
	return finding.Location{URL: t.f.RedirectURI, Method: http.MethodGet, Parameter: "code", ParameterIn: "query"}
}

func (t *flowTester) emit(rule, key, how string, ex *httpx.Exchange) {
	ev := finding.Evidence{}
	if ex != nil {
		ev = ex.Evidence()
	}
	ev.Data = map[string]string{"client_id": t.f.ClientID, "redirect_uri": t.f.RedirectURI, "how": how}
	t.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: t.loc(), Key: t.f.ClientID + " " + key, Evidence: ev})
}

// clientTests send held callbacks to the client changed.
func (t *flowTester) clientTests(ctx context.Context) {
	// The same callback twice, each time with the cookies the browser had.
	if cb, err := t.hold(ctx, t.f.Start); err == nil {
		if c1, _ := t.replay(ctx, cb.url, cb.cookie); t.signedIn(ctx, c1) {
			if c2, ex := t.replay(ctx, cb.url, cb.cookie); t.signedIn(ctx, c2) {
				t.emit(ruleCodeReuse, "client", "the client's callback, sent a second time with the same code, signed in again", ex)
			}
		}
	}
	// Another state.
	if cb, err := t.hold(ctx, t.f.Start); err == nil && cb.url.Query().Get("state") != "" {
		u := *cb.url
		q := u.Query()
		q.Set("state", "yw"+inject.Letters(16))
		u.RawQuery = q.Encode()
		if c, ex := t.replay(ctx, &u, cb.cookie); t.signedIn(ctx, c) {
			t.emit(ruleStateUnchecked, "client", "the client's callback with a state it never sent signed in", ex)
		}
	}
	// One session's code in another session's callback.
	if cb, err := t.hold(ctx, t.f.Start); err == nil {
		state, cookie := t.otherSession(ctx)
		if cookie != "" {
			u := *cb.url
			q := u.Query()
			if state != "" {
				q.Set("state", state)
			}
			u.RawQuery = q.Encode()
			if c, ex := t.replay(ctx, &u, cookie); t.signedIn(ctx, c) {
				t.emit(ruleCodeInjection, "client", "a code the provider issued to one browser's sign-in signed in another browser, "+
					"in a sign-in that browser started", ex)
			}
		}
	}
}

// otherSession starts the flow in a cookie jar of its own, as another
// browser would, and returns the state its authorization request carries
// and the cookies the client set for it.
func (t *flowTester) otherSession(ctx context.Context) (string, string) {
	jar := map[string]string{}
	cur, err := url.Parse(t.f.Start)
	if err != nil {
		return "", ""
	}
	client, _ := url.Parse(t.f.RedirectURI)
	for range maxHops {
		if a, ok := asAuthorize(cur.String(), cur); ok && a.Query().Get("client_id") == t.f.ClientID {
			return a.Query().Get("state"), joinCookies(jar)
		}
		req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, cur.String(), nil)
		if err != nil {
			return "", ""
		}
		if strings.EqualFold(cur.Host, client.Host) {
			if c := joinCookies(jar); c != "" {
				req.Header.Set("Cookie", c)
			}
		}
		ex, err := t.env.HTTP.Do(req)
		if err != nil {
			return "", ""
		}
		if strings.EqualFold(cur.Host, client.Host) {
			for _, c := range ex.Response.Cookies() {
				jar[c.Name] = c.Value
			}
		}
		loc := ex.Response.Header.Get("Location")
		if loc == "" {
			return "", ""
		}
		if cur, err = cur.Parse(loc); err != nil {
			return "", ""
		}
	}
	return "", ""
}

// tokenResponse is what a token endpoint answers.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
}

func (t *flowTester) exchange(ctx context.Context, code, verifier string) (tokenResponse, *httpx.Exchange) {
	body := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {t.f.RedirectURI}, "client_id": {t.f.ClientID}}
	if verifier != "" {
		body.Set("code_verifier", verifier)
	}
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, t.f.TokenEndpoint, strings.NewReader(body.Encode()))
	if err != nil {
		return tokenResponse{}, nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ex, err := t.env.HTTP.Do(req)
	if err != nil {
		return tokenResponse{}, nil
	}
	var tr tokenResponse
	_ = json.Unmarshal(ex.Body, &tr)
	if tr.AccessToken != "" {
		t.env.HTTP.AddSecrets(tr.AccessToken)
	}
	return tr, ex
}

// providerTests exchange codes the scan asked for itself, for a public
// client: without the PKCE verifier, and twice.
func (t *flowTester) providerTests(ctx context.Context) {
	if t.f.TokenEndpoint == "" {
		return
	}
	// A public client: a code that doesn't exist is refused as a code
	// (invalid_grant), not for the client's missing secret.
	if tr, _ := t.exchange(ctx, "yw"+inject.Letters(20), ""); tr.Error != "invalid_grant" {
		t.env.Log.Debug("oauth: not a public client; its codes aren't exchanged", "client", t.f.ClientID, "error", tr.Error)
		return
	}
	t.env.Log.Debug("oauth: a public client; exchanging its codes", "client", t.f.ClientID)
	code := func(challenge string) string {
		set := map[string]string{"code_challenge": "", "code_challenge_method": ""}
		if challenge != "" {
			set["code_challenge"], set["code_challenge_method"] = challenge, "S256"
		}
		f := flow{authorize: t.f.Authorize}
		cb, err := t.hold(ctx, authorizeWith(f, set))
		if err != nil {
			return ""
		}
		return cb.url.Query().Get("code")
	}
	verifier := "yw" + inject.Token(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	// A code asked for with a challenge, exchanged without the verifier.
	if c := code(challenge); c != "" {
		tr, ex := t.exchange(ctx, c, "")
		t.env.Log.Debug("oauth: a code exchanged without its verifier", "client", t.f.ClientID, "token", tr.AccessToken != "", "error", tr.Error)
		if tr.AccessToken != "" {
			t.emit(rulePKCENotChecked, "verifier", "the token endpoint exchanged a code asked for with a PKCE challenge, without the verifier", ex)
		}
	}
	// The same code twice.
	if c := code(challenge); c != "" {
		if tr, _ := t.exchange(ctx, c, verifier); tr.AccessToken != "" {
			tr2, ex := t.exchange(ctx, c, verifier)
			t.env.Log.Debug("oauth: a code exchanged twice", "client", t.f.ClientID, "token", tr2.AccessToken != "", "error", tr2.Error)
			if tr2.AccessToken != "" {
				t.emit(ruleCodeReuse, "provider", "the token endpoint exchanged the same code twice", ex)
			}
		}
	}
}

// browserFlows loads the target and the account's sign-in page in a
// browser and returns the authorization requests it is sent to that aren't
// among known.
func browserFlows(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account, known []facts.OAuthFlow) []facts.OAuthFlow {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	tap, err := tab.StartTap(func(o browser.Outbound) bool {
		// Hold the request itself: the provider's sign-in page isn't needed.
		_, ok := asAuthorize(o.URL, mustURL(o.URL))
		return ok && o.Type == "Document"
	})
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, f := range known {
		seen[flowKey(f.Authorize)] = true
	}
	var out []facts.OAuthFlow
	starts := []string{env.Target.String()}
	if u := acct.LoginURL(); u != "" {
		starts = append(starts, u)
	}
	for _, start := range starts {
		if ctx.Err() != nil {
			break
		}
		_ = tab.Navigate(ctx, start)
		tab.Settle(ctx)
		for _, o := range tap.Drain() {
			a, ok := asAuthorize(o.URL, mustURL(o.URL))
			if !ok || seen[flowKey(a)] {
				continue
			}
			seen[flowKey(a)] = true
			tok := ""
			for _, cand := range wellKnown(a) {
				if m := fetchMetadata(ctx, env, cand); m != nil {
					tok = m.TokenEndpoint
					break
				}
			}
			out = append(out, facts.OAuthFlow{Authorize: a, ClientID: a.Query().Get("client_id"), RedirectURI: a.Query().Get("redirect_uri"),
				Start: start, TokenEndpoint: tok})
		}
	}
	tap.Stop()
	return out
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}
