// Package oauth finds the OAuth 2.0 and OpenID Connect flows a site uses
// (the authorization requests it sends browsers to, and the provider's
// metadata) and tests them: what the client asks for (state, PKCE), what
// the provider offers (the implicit flow, the password grant, plain PKCE,
// open client registration), and whether the provider sends a code to a
// redirect URI other than the client's.
package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	ruleStateMissing     = "auth.oauth.state-missing"
	rulePKCEMissing      = "auth.oauth.pkce-missing"
	rulePKCEPlain        = "auth.oauth.pkce-plain"
	ruleImplicit         = "auth.oauth.implicit"
	rulePasswordGrant    = "auth.oauth.password-grant" //nolint:gosec // a rule ID, not a credential
	ruleOpenRegistration = "auth.oauth.open-registration"
	ruleRedirectURI      = "auth.oauth.redirect-uri"
	ruleRedirectLoose    = "auth.oauth.redirect-uri-loose"
	ruleNoIss            = "auth.oauth.no-iss-parameter"
	ruleNoPAR            = "auth.oauth.par-not-required"
	ruleNoSenderBound    = "auth.oauth.no-sender-constrained-tokens"
	ruleSharedSecretAuth = "auth.oauth.client-auth-shared-secret" //nolint:gosec // a rule ID, not a credential
)

// maxFlows bounds the flows (provider and client) tested.
const maxFlows = 4

// maxHops bounds the redirects followed from a sign-in entry point.
const maxHops = 6

// Check finds the site's OAuth flows and tests them.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.oauth",
		Name: "OAuth 2.0 and OpenID Connect",
		Description: "Finds the authorization requests the site sends browsers to (in its pages, redirects, and sign-in " +
			"links) and the provider's metadata; reports a request without state or PKCE, a provider offering the " +
			"implicit flow, the password grant, plain PKCE, or open client registration; and asks the provider for codes " +
			"sent to redirect URIs other than the client's.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "oauth"},
		Rules: []string{ruleStateMissing, rulePKCEMissing, rulePKCEPlain, ruleImplicit, rulePasswordGrant, ruleOpenRegistration,
			ruleRedirectURI, ruleRedirectLoose, ruleNoIss, ruleNoPAR, ruleNoSenderBound, ruleSharedSecretAuth},
		Observes: []string{"auth.oauth"},
	}
}

// flow is an authorization request a client sends browsers to.
type flow struct {
	authorize *url.URL // as the client sent it
	endpoint  *url.URL // the authorization endpoint (no query)
	clientID  string
	redirect  string
	from      string // the page or redirect it was seen in
	start     string // a URL that starts the flow when a browser loads it, if known
	ex        *httpx.Exchange
}

func (f flow) param(name string) string { return f.authorize.Query().Get(name) }

func (f flow) key() string { return f.endpoint.String() + " " + f.clientID }

// flowKey is the key of the flow an authorization request belongs to.
func flowKey(u *url.URL) string {
	ep := *u
	ep.RawQuery, ep.Fragment = "", ""
	return ep.String() + " " + u.Query().Get("client_id")
}

// metadata is a provider's discovery document (OpenID Connect discovery,
// or RFC 8414).
type metadata struct {
	url                    string
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	RegistrationEndpoint   string   `json:"registration_endpoint"`
	ResponseTypes          []string `json:"response_types_supported"`
	GrantTypes             []string `json:"grant_types_supported"`
	CodeChallengeMethods   []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthTypes []string `json:"token_endpoint_auth_methods_supported"`
	// Hardening (RFC 9207, 9126, 9449, 8705).
	IssParameter  bool     `json:"authorization_response_iss_parameter_supported"`
	RequirePAR    bool     `json:"require_pushed_authorization_requests"`
	DPoPAlgs      []string `json:"dpop_signing_alg_values_supported"`
	TLSBoundToken bool     `json:"tls_client_certificate_bound_access_tokens"`
	ex            *httpx.Exchange
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	flows := findFlows(ctx, env)
	metas := findMetadata(ctx, env, flows)
	if len(flows) == 0 && len(metas) == 0 {
		return nil
	}
	observe(env, flows, metas)
	var pub []facts.OAuthFlow
	for _, f := range flows {
		start := f.authorize.String()
		if f.start != "" {
			start = f.start
		}
		tok := ""
		if m := metaFor(f, metas); m != nil {
			tok = m.TokenEndpoint
		}
		pub = append(pub, facts.OAuthFlow{Authorize: f.authorize, ClientID: f.clientID, RedirectURI: f.redirect, Start: start, TokenEndpoint: tok})
	}
	engine.Append(env.KB, facts.OAuthFlows, pub...)
	for _, f := range flows {
		checkRequest(env, f)
	}
	for _, m := range metas {
		checkMetadata(ctx, env, m)
	}
	for _, f := range flows {
		if ctx.Err() != nil {
			break
		}
		testRedirectURI(ctx, env, f)
		testImplicit(ctx, env, f, metas)
		testPlainPKCE(ctx, env, f, metas)
		testPasswordGrant(ctx, env, f, metas)
	}
	return nil
}

var (
	urlInText = regexp.MustCompile(`https?://[^\s"'<>\\]+|/[^\s"'<>\\]*\?[^\s"'<>\\]+`)
	// signInLink finds links that start a sign-in with another site.
	signInLink = regexp.MustCompile(`(?i)<a[^>]+href\s*=\s*["']([^"']+)["'][^>]*>([^<]{0,200})`)
	ssoWords   = regexp.MustCompile(`(?i)sign ?in with|log ?in with|continue with|single sign.?on|\bsso\b|oauth|openid|oidc|keycloak|google|github|gitlab|microsoft|azure|okta|auth0`)
)

// ssoAction is a form action that starts a sign-in with another site.
var ssoAction = regexp.MustCompile(`(?i)oidc|oauth|openid|sso|saml|/auth/[a-z0-9_-]+$|social|login/[a-z0-9_-]+$`)

// typesSomething reports whether a form asks for anything typed.
func typesSomething(f facts.Form) bool {
	for _, fld := range f.Form.Fields {
		switch fld.Type {
		case "hidden", "submit", "button", "image", "reset", "checkbox", "radio":
		default:
			return true
		}
	}
	return false
}

// submitStart loads a sign-in form's page (for its cookies), submits the
// form as the browser would, and follows where it leads.
func submitStart(ctx context.Context, env *engine.Env, f facts.Form, found func(*url.URL, string, *httpx.Exchange)) {
	page, err := getAnon(ctx, env, f.Page.String())
	if err != nil {
		return
	}
	jar := map[string]string{}
	for _, c := range page.Response.Cookies() {
		jar[f.Page.Host+"\x00"+c.Name] = c.Value
	}
	// The token as the page has it now, not as it was crawled.
	values := url.Values{}
	_, forms := htmlx.Parse(f.Page, page.Body)
	for _, pf := range forms {
		if pf.Action != nil && pf.Action.String() == f.Form.Action.String() {
			for _, fld := range pf.Fields {
				if fld.Name != "" && fld.Type != "submit" {
					values.Set(fld.Name, fld.Value)
				}
			}
		}
	}
	method := f.Form.Method
	if method == "" {
		method = http.MethodGet
	}
	var req *http.Request
	if method == http.MethodGet {
		u := *f.Form.Action
		u.RawQuery = values.Encode()
		req, err = http.NewRequestWithContext(httpx.Anonymous(ctx), method, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(httpx.Anonymous(ctx), method, f.Form.Action.String(), strings.NewReader(values.Encode()))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return
	}
	if c := cookieHeader(jar, f.Page.Host); c != "" {
		req.Header.Set("Cookie", c)
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return
	}
	loc := ex.Response.Header.Get("Location")
	env.Log.Debug("oauth: submitted a sign-in form", "action", f.Form.Action.String(), "status", ex.Response.StatusCode, "location", loc)
	if loc == "" {
		return
	}
	next, err := f.Form.Action.Parse(loc)
	if err != nil {
		return
	}
	if a, ok := asAuthorize(next.String(), next); ok {
		found(a, f.Page.String(), ex)
		return
	}
	follow(ctx, env, next.String(), found)
}

// entryPaths are sign-in entry points that may redirect to a provider.
var entryPaths = []string{"/login", "/signin", "/sign-in", "/auth/login", "/user/login", "/users/sign_in", "/account/login",
	"/sso", "/sso/login", "/oauth/login", "/oauth2/authorization/oidc", "/oauth2/authorization/keycloak", "/auth/oidc",
	"/login/oauth", "/login/generic_oauth", "/oauth/start", "/oauth2/start", "/.auth/login/aad", "/accounts/login"}

// asAuthorize returns u as an authorization request: a client_id, and a
// response_type or redirect_uri.
func asAuthorize(raw string, base *url.URL) (*url.URL, bool) {
	raw = html.UnescapeString(strings.TrimRight(raw, ".,;)"))
	u, err := base.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, false
	}
	q := u.Query()
	if q.Get("client_id") == "" || (q.Get("response_type") == "" && q.Get("redirect_uri") == "") {
		return nil, false
	}
	return u, true
}

// findFlows finds authorization requests in the pages crawled (their
// redirects, links, and scripts), and from the sign-in entry points and
// "sign in with" links, following their redirects.
func findFlows(ctx context.Context, env *engine.Env) []flow {
	byKey := map[string]flow{}
	var order []string
	add := func(u *url.URL, from string, ex *httpx.Exchange) {
		ep := *u
		ep.RawQuery, ep.Fragment = "", ""
		f := flow{authorize: u, endpoint: &ep, clientID: u.Query().Get("client_id"), redirect: u.Query().Get("redirect_uri"), from: from, ex: ex}
		if _, ok := byKey[f.key()]; ok {
			return
		}
		byKey[f.key()] = f
		order = append(order, f.key())
	}
	scan := func(ex *httpx.Exchange) {
		if ex == nil || ex.Request == nil || ex.Response == nil {
			return
		}
		base := ex.Request.URL
		if loc := ex.Response.Header.Get("Location"); loc != "" {
			if u, ok := asAuthorize(loc, base); ok {
				add(u, base.String(), ex)
			}
		}
		if bytes.Contains(ex.Body, []byte("client_id")) {
			for _, m := range urlInText.FindAll(ex.Body, -1) {
				if u, ok := asAuthorize(string(m), base); ok {
					add(u, base.String(), ex)
				}
			}
		}
	}
	var entries []string
	seen := map[string]bool{}
	pages := append([]*httpx.Exchange{}, engine.Slice(env.KB, facts.Pages)...)
	if root, ok := engine.Get(env.KB, facts.Root); ok {
		pages = append(pages, root)
	}
	for _, ex := range append(pages, engine.Slice(env.KB, facts.Scripts)...) {
		scan(ex)
	}
	// "Sign in with ..." links on the pages crawled.
	for _, ex := range pages {
		if ex == nil || ex.Request == nil {
			continue
		}
		for _, m := range signInLink.FindAllSubmatch(ex.Body, -1) {
			href, text := string(m[1]), string(m[2])
			if !ssoWords.MatchString(text+" "+href) || strings.HasPrefix(href, "#") || strings.HasPrefix(strings.ToLower(href), "javascript:") {
				continue
			}
			if u, err := ex.Request.URL.Parse(html.UnescapeString(href)); err == nil && !seen[u.String()] {
				seen[u.String()] = true
				entries = append(entries, u.String())
			}
		}
	}
	for _, p := range entryPaths {
		if u, err := env.Target.Parse(p); err == nil && !seen[u.String()] {
			seen[u.String()] = true
			entries = append(entries, u.String())
		}
	}
	for _, e := range entries {
		if ctx.Err() != nil || len(order) >= maxFlows {
			break
		}
		entry := e
		follow(ctx, env, e, func(u *url.URL, from string, ex *httpx.Exchange) {
			add(u, from, ex)
			if f, ok := byKey[flowKey(u)]; ok && f.start == "" {
				f.start = entry
				byKey[flowKey(u)] = f
			}
		})
	}
	// Sign-in buttons that are forms (BookStack's "Login with ..." posts
	// to /oidc/login): a form to an SSO-looking action, with nothing to
	// type, submitted with its page's cookies and its own token.
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if ctx.Err() != nil || len(order) >= maxFlows {
			break
		}
		if f.Form.Action == nil || !ssoAction.MatchString(f.Form.Action.Path) || typesSomething(f) {
			continue
		}
		env.Log.Debug("oauth: a sign-in form to try", "action", f.Form.Action.String(), "page", f.Page.String())
		submitStart(ctx, env, f, func(u *url.URL, from string, ex *httpx.Exchange) { add(u, from, ex) })
	}
	out := make([]flow, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	return out[:min(len(out), maxFlows)]
}

// follow requests start and the redirects after it (to any host), with
// the cookies they set, calling found for an authorization request.
func follow(ctx context.Context, env *engine.Env, start string, found func(*url.URL, string, *httpx.Exchange)) {
	cur := start
	jar := map[string]string{}
	for range maxHops {
		u, err := url.Parse(cur)
		if err != nil {
			return
		}
		if a, ok := asAuthorize(cur, u); ok {
			found(a, start, nil)
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return
		}
		if c := cookieHeader(jar, u.Host); c != "" {
			req.Header.Set("Cookie", c)
		}
		ctxReq := req.Context()
		if !strings.EqualFold(u.Hostname(), env.Target.Hostname()) {
			ctxReq = httpx.Anonymous(ctxReq) // another site: none of the target's credentials
		}
		ex, err := env.HTTP.Do(req.WithContext(ctxReq))
		if err != nil {
			return
		}
		for _, c := range ex.Response.Cookies() {
			jar[u.Host+"\x00"+c.Name] = c.Value
		}
		loc := ex.Response.Header.Get("Location")
		if ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 || loc == "" {
			// A page that sends the browser on by script or meta refresh.
			for _, m := range urlInText.FindAll(ex.Body, -1) {
				if a, ok := asAuthorize(string(m), u); ok {
					found(a, start, ex)
					return
				}
			}
			return
		}
		next, err := u.Parse(loc)
		if err != nil {
			return
		}
		if a, ok := asAuthorize(next.String(), u); ok {
			found(a, start, ex)
			return
		}
		cur = next.String()
	}
}

func cookieHeader(jar map[string]string, host string) string {
	var parts []string
	for k, v := range jar {
		h, name, _ := strings.Cut(k, "\x00")
		if h == host {
			parts = append(parts, name+"="+v)
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "; ")
}

// findMetadata fetches the providers' discovery documents: at each prefix
// of an authorization endpoint's path (Keycloak's realm), and the
// target's own.
func findMetadata(ctx context.Context, env *engine.Env, flows []flow) []*metadata {
	var bases []*url.URL
	for _, f := range flows {
		bases = append(bases, f.endpoint)
	}
	bases = append(bases, env.Target)
	tried := map[string]bool{}
	var out []*metadata
	seenIssuer := map[string]bool{}
	for _, b := range bases {
		for _, cand := range wellKnown(b) {
			if tried[cand] || ctx.Err() != nil {
				continue
			}
			tried[cand] = true
			m := fetchMetadata(ctx, env, cand)
			if m == nil || seenIssuer[m.Issuer+m.AuthorizationEndpoint] {
				continue
			}
			seenIssuer[m.Issuer+m.AuthorizationEndpoint] = true
			out = append(out, m)
			break // one document per base
		}
	}
	return out
}

// wellKnown returns the discovery URLs to try for an endpoint: OpenID
// Connect's (issuer + /.well-known/openid-configuration) and RFC 8414's
// (/.well-known/oauth-authorization-server + issuer path), for each
// prefix of its path, longest first.
func wellKnown(u *url.URL) []string {
	origin := u.Scheme + "://" + u.Host
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	var out []string
	for i := len(segs); i >= 0; i-- {
		prefix := ""
		if i > 0 && segs[0] != "" {
			prefix = "/" + strings.Join(segs[:i], "/")
		}
		out = append(out, origin+prefix+"/.well-known/openid-configuration", origin+"/.well-known/oauth-authorization-server"+prefix)
	}
	return out
}

func fetchMetadata(ctx context.Context, env *engine.Env, raw string) *metadata {
	ex, err := env.HTTP.Get(httpx.Anonymous(ctx), raw)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var m metadata
	if json.Unmarshal(ex.Body, &m) != nil || m.AuthorizationEndpoint == "" && m.TokenEndpoint == "" {
		return nil
	}
	m.url, m.ex = raw, ex
	return &m
}

func observe(env *engine.Env, flows []flow, metas []*metadata) {
	var items []string
	for _, f := range flows {
		items = append(items, f.endpoint.String()+" (client "+f.clientID+", redirect "+f.redirect+")")
	}
	for _, m := range metas {
		items = append(items, "metadata: "+m.url)
	}
	env.Observe(finding.Observation{Kind: "auth.oauth", Subject: env.Target.String(), Value: strconv.Itoa(len(flows)), Items: items})
}

// evidenceFor is a flow's evidence: the exchange it was seen in, and the
// request's parts.
func evidenceFor(f flow) finding.Evidence {
	ev := finding.Evidence{}
	if f.ex != nil {
		ev = f.ex.Evidence()
	}
	ev.Data = map[string]string{"authorization_request": f.authorize.String(), "client_id": f.clientID, "redirect_uri": f.redirect,
		"seen_at": f.from}
	return ev
}

// checkRequest reports what the client's authorization request lacks.
func checkRequest(env *engine.Env, f flow) {
	rt := f.param("response_type")
	loc := finding.Location{URL: f.from, Method: http.MethodGet}
	if f.param("state") == "" {
		ev := evidenceFor(f)
		ev.Data["how"] = "the client's authorization request has no state parameter"
		env.Emit(finding.Finding{RuleID: ruleStateMissing, Confidence: finding.ConfidenceFirm, Location: loc, Key: f.key(), Evidence: ev})
	}
	if strings.Contains(rt, "code") {
		switch m := f.param("code_challenge_method"); {
		case f.param("code_challenge") == "":
			ev := evidenceFor(f)
			ev.Data["how"] = "the client asks for a code without a PKCE code_challenge"
			env.Emit(finding.Finding{RuleID: rulePKCEMissing, Confidence: finding.ConfidenceFirm, Location: loc, Key: f.key(), Evidence: ev})
		case m == "" || strings.EqualFold(m, "plain"):
			ev := evidenceFor(f)
			ev.Data["how"] = "the client's PKCE challenge is the verifier itself (code_challenge_method plain, or none given)"
			env.Emit(finding.Finding{RuleID: rulePKCEPlain, Confidence: finding.ConfidenceFirm, Location: loc, Key: f.key(), Evidence: ev})
		}
	}
	if slices.Contains(strings.Fields(rt), "token") {
		ev := evidenceFor(f)
		ev.Data["how"] = "the client asks for an access token in the redirect (response_type " + rt + ")"
		env.Emit(finding.Finding{RuleID: ruleImplicit, Confidence: finding.ConfidenceCertain, Location: loc, Key: f.key(), Evidence: ev})
	}
}

// checkMetadata reports what the provider offers to anyone: open client
// registration. (The password grant and plain PKCE are tried with the
// client seen: a provider lists them whether or not that client may use
// them, as Keycloak does.)
func checkMetadata(ctx context.Context, env *engine.Env, m *metadata) {
	hardening(env, m)
	if m.RegistrationEndpoint != "" {
		if open, ex := registrationOpen(ctx, env, m.RegistrationEndpoint); open {
			ev := ex.Evidence()
			ev.Data = map[string]string{"metadata": m.url, "registration_endpoint": m.RegistrationEndpoint,
				"how": "the registration endpoint judged a client's metadata without asking for a token (an initial access token)"}
			env.Emit(finding.Finding{RuleID: ruleOpenRegistration, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: m.RegistrationEndpoint, Method: http.MethodPost}, Key: m.RegistrationEndpoint, Evidence: ev})
		}
	}
}

// registrationOpen sends the registration endpoint metadata it must refuse
// (a redirect URI that isn't a URL): an endpoint open to anyone answers
// with an invalid_redirect_uri or invalid_client_metadata error, one that
// needs a token with 401 or 403. Nothing is registered.
func registrationOpen(ctx context.Context, env *engine.Env, endpoint string) (bool, *httpx.Exchange) {
	body := `{"client_name":"yawast probe","redirect_uris":["not a url"],"grant_types":["authorization_code"]}`
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return false, nil
	}
	req.Header.Set("Content-Type", "application/json")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return false, nil
	}
	if ex.Response.StatusCode == http.StatusBadRequest && bytes.Contains(ex.Body, []byte("invalid_")) &&
		!bytes.Contains(ex.Body, []byte("invalid_token")) && !bytes.Contains(ex.Body, []byte("invalid_client\"")) {
		return true, ex
	}
	return false, ex
}

// redirectVariant is a redirect URI a provider must refuse for the client,
// and how severe accepting it is.
type redirectVariant struct {
	name, uri string
	severity  string // as the rule's, or lower
}

// variants returns redirect URIs other than the client's: another host,
// the client's host as a prefix of another, userinfo, a subdomain, plain
// HTTP, another port, an extra path, and path traversal.
func variants(redirect string) []redirectVariant {
	u, err := url.Parse(redirect)
	if err != nil || u.Host == "" {
		return nil
	}
	tag := "yw" + strings.ToLower(inject.Letters(8))
	evil := tag + ".example.com"
	with := func(f func(v *url.URL)) string {
		v := *u
		f(&v)
		return v.String()
	}
	out := []redirectVariant{
		{"another host", with(func(v *url.URL) { v.Host = evil }), "high"},
		{"the host as a prefix", with(func(v *url.URL) { v.Host = u.Hostname() + "." + evil + portOf(u) }), "high"},
		{"userinfo", u.Scheme + "://" + u.Host + "@" + evil + u.EscapedPath(), "high"},
		{"a subdomain", with(func(v *url.URL) { v.Host = tag + "." + u.Host }), "loose"},
		{"another port", with(func(v *url.URL) { v.Host = u.Hostname() + ":" + strconv.Itoa(otherPort(u)) }), "loose"},
		{"an extra path", with(func(v *url.URL) { v.Path = strings.TrimRight(u.Path, "/") + "/" + tag }), "loose"},
		{"path traversal", with(func(v *url.URL) { v.Path = strings.TrimRight(u.Path, "/") + "/../" + tag }), "loose"},
	}
	if u.Scheme == "https" {
		out = append(out, redirectVariant{"plain HTTP", with(func(v *url.URL) { v.Scheme = "http" }), "loose"})
	}
	return out
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return ":" + p
	}
	return ""
}

func otherPort(u *url.URL) int {
	p, _ := strconv.Atoi(u.Port())
	if p == 0 {
		p = 443
		if u.Scheme == "http" {
			p = 80
		}
	}
	if p == 8443 {
		return 9443
	}
	return 8443
}

// refusedWords are what a provider says when it refuses a redirect URI.
var refusedWords = regexp.MustCompile(`(?i)invalid[ _-]?(parameter: )?redirect|redirect[ _-]?uri[^<]{0,80}(invalid|mismatch|not (allowed|registered|valid|match))|` +
	`invalid_request|unauthorized_client|invalid_client|does not match|not registered|mismatch`)

// authorizeWith returns the flow's authorization request with params set.
func authorizeWith(f flow, set map[string]string) string {
	u := *f.authorize
	q := u.Query()
	for k, v := range set {
		if v == "" {
			q.Del(k)
		} else {
			q.Set(k, v)
		}
	}
	// A fresh state, so the provider sees a request of its own.
	if q.Get("state") != "" {
		q.Set("state", "yw"+inject.Letters(12))
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// accepted reports whether the provider's answer to a request accepted it,
// judged against two answers to the client's own request: a redirect to
// the URI asked for (certain), or an answer like the client's own with no
// refusal in it (firm). where is the URI the request asked to be sent to.
func accepted(ex *httpx.Exchange, cmp *inject.Comparer, base *httpx.Exchange, where string, registered string) (bool, finding.Confidence) {
	loc := ex.Response.Header.Get("Location")
	if loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if l, err := ex.Request.URL.Parse(loc); err == nil {
			// Sent on to the URI asked for: its scheme, host and port, and its
			// path (up to a traversal, which may be resolved).
			w, _ := url.Parse(where)
			if w != nil && strings.EqualFold(l.Scheme, w.Scheme) && strings.EqualFold(l.Host, w.Host) &&
				(strings.HasPrefix(l.Path, strings.Split(w.Path, "/..")[0]) || strings.HasPrefix(l.Path, path.Clean(w.Path))) {
				return true, finding.ConfidenceCertain
			}
		}
	}
	if ex.Response.StatusCode >= 400 || refusedWords.Match(ex.Body) {
		return false, finding.ConfidenceTentative
	}
	// The page may hold the redirect URI asked for (a "back to the
	// application" link, or Keycloak's client_data): stripped, both ways.
	if cmp != nil && cmp.Same(ex, base, uriForms(where, registered)...) {
		return true, finding.ConfidenceFirm
	}
	// Or the same page in its parts (a sign-in page's tokens differ from
	// one answer to the next in ways two samples don't show): the status,
	// the title, and the forms' actions and fields.
	if shape(ex) != "" && shape(ex) == shape(base) {
		return true, finding.ConfidenceFirm
	}
	return false, finding.ConfidenceTentative
}

// getAnon requests raw without the target's credentials.
func getAnon(ctx context.Context, env *engine.Env, raw string) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

// testRedirectURI asks the provider for codes sent to redirect URIs other
// than the client's.
func testRedirectURI(ctx context.Context, env *engine.Env, f flow) {
	if f.redirect == "" {
		return
	}
	// The client's own request, twice: what accepting looks like, and what
	// changes from one answer to the next.
	a, err1 := getAnon(ctx, env, authorizeWith(f, nil))
	b, err2 := getAnon(ctx, env, authorizeWith(f, nil))
	if err1 != nil || err2 != nil || a.Response.StatusCode >= 400 || refusedWords.Match(a.Body) {
		env.Log.Debug("oauth: the client's own authorization request was refused", "endpoint", f.endpoint.String())
		return
	}
	cmp := inject.NewComparer(a, b)
	var hits []redirectVariant
	var first *httpx.Exchange
	conf := finding.ConfidenceFirm
	for _, v := range variants(f.redirect) {
		if ctx.Err() != nil {
			return
		}
		ex, err := getAnon(ctx, env, authorizeWith(f, map[string]string{"redirect_uri": v.uri}))
		if err != nil {
			continue
		}
		ok, c := accepted(ex, cmp, a, v.uri, f.redirect)
		if !ok {
			continue
		}
		hits = append(hits, v)
		if first == nil || c == finding.ConfidenceCertain && conf != finding.ConfidenceCertain {
			first, conf = ex, c
		}
	}
	// Another site gets the code (high); or a URI that needs a second flaw
	// on the client's site to steal it (medium).
	var high, loose []redirectVariant
	for _, h := range hits {
		if h.severity == "high" {
			high = append(high, h)
		} else {
			loose = append(loose, h)
		}
	}
	emit := func(rule string, hs []redirectVariant) {
		if len(hs) == 0 {
			return
		}
		var names, uris []string
		for _, h := range hs {
			names = append(names, h.name)
			uris = append(uris, h.uri)
		}
		ev := first.Evidence()
		ev.Data = map[string]string{"client_id": f.clientID, "registered_redirect_uri": f.redirect, "accepted": strings.Join(names, ", "),
			"redirect_uris": strings.Join(uris, " "), "seen_at": f.from,
			"how": "the provider took redirect URIs other than the client's as its own: " + strings.Join(names, ", ")}
		env.Emit(finding.Finding{RuleID: rule, Confidence: conf,
			Location: finding.Location{URL: f.endpoint.String(), Method: http.MethodGet, Parameter: "redirect_uri", ParameterIn: "query"},
			Key:      f.key(), Evidence: ev})
	}
	emit(ruleRedirectURI, high)
	emit(ruleRedirectLoose, loose)
}

// testImplicit asks the provider for a token in the redirect for a client
// that asks for a code: one it grants is a client that can be used with
// the implicit flow, whose tokens end up in browser history and Referers.
func testImplicit(ctx context.Context, env *engine.Env, f flow, metas []*metadata) {
	rt := f.param("response_type")
	if rt == "" || slices.Contains(strings.Fields(rt), "token") || f.redirect == "" {
		return
	}
	// Only where the provider offers it at all.
	offered := len(metas) == 0
	for _, m := range metas {
		if m.AuthorizationEndpoint == f.endpoint.String() || len(metas) == 1 {
			offered = slices.ContainsFunc(m.ResponseTypes, func(s string) bool { return slices.Contains(strings.Fields(s), "token") })
		}
	}
	if !offered {
		return
	}
	a, err1 := getAnon(ctx, env, authorizeWith(f, nil))
	b, err2 := getAnon(ctx, env, authorizeWith(f, nil))
	if err1 != nil || err2 != nil {
		return
	}
	cmp := inject.NewComparer(a, b)
	set := map[string]string{"response_type": "token", "code_challenge": "", "code_challenge_method": ""}
	if strings.Contains(f.param("scope"), "openid") {
		set["response_type"] = "id_token token"
		set["nonce"] = "yw" + inject.Letters(12)
	}
	ex, err := getAnon(ctx, env, authorizeWith(f, set))
	if err != nil {
		return
	}
	if loc := ex.Response.Header.Get("Location"); strings.Contains(loc, "error=") || strings.Contains(loc, "unsupported_response_type") {
		return
	}
	if ok, c := accepted(ex, cmp, a, f.redirect, f.redirect); ok || c == finding.ConfidenceCertain {
		ev := ex.Evidence()
		ev.Data = map[string]string{"client_id": f.clientID, "response_type": set["response_type"],
			"how": "the provider took a request for tokens in the redirect (the implicit flow) for a client that asks for a code"}
		env.Emit(finding.Finding{RuleID: ruleImplicit, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: f.endpoint.String(), Method: http.MethodGet, Parameter: "response_type", ParameterIn: "query"},
			Key:      f.key(), Evidence: ev})
	}
}

// uriForms are the ways a page may hold redirect URIs: as they are, URL-
// and HTML-encoded, and in base64 (inside Keycloak's client_data).
func uriForms(uris ...string) []string {
	var out []string
	for _, u := range uris {
		if u == "" {
			continue
		}
		out = append(out, u, url.QueryEscape(u), url.PathEscape(u), html.EscapeString(u), strings.ReplaceAll(u, "/", "\\/"))
	}
	return out
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	formRe  = regexp.MustCompile(`(?is)<form[^>]*action\s*=\s*["']([^"'?]*)`)
	inputRe = regexp.MustCompile(`(?is)<input[^>]*name\s*=\s*["']([^"']+)["']`)
)

// shape is a page's status, title, form actions (without their queries),
// and input names: what a sign-in page keeps from one answer to the next.
// "" for a page with no form.
func shape(ex *httpx.Exchange) string {
	forms := formRe.FindAllSubmatch(ex.Body, -1)
	if len(forms) == 0 {
		return ""
	}
	var parts []string
	parts = append(parts, strconv.Itoa(ex.Response.StatusCode))
	if m := titleRe.FindSubmatch(ex.Body); m != nil {
		parts = append(parts, strings.TrimSpace(string(m[1])))
	}
	for _, m := range forms {
		parts = append(parts, "form:"+string(m[1]))
	}
	for _, m := range inputRe.FindAllSubmatch(ex.Body, -1) {
		parts = append(parts, "input:"+string(m[1]))
	}
	return strings.Join(parts, "|")
}

// metaFor returns the metadata for a flow's provider, or nil.
func metaFor(f flow, metas []*metadata) *metadata {
	for _, m := range metas {
		if m.AuthorizationEndpoint == f.endpoint.String() {
			return m
		}
	}
	if len(metas) == 1 {
		return metas[0]
	}
	return nil
}

// testPlainPKCE asks the provider for a code for the client with a plain
// PKCE challenge: one it takes lets anyone who sees the request redeem an
// intercepted code.
func testPlainPKCE(ctx context.Context, env *engine.Env, f flow, metas []*metadata) {
	if !strings.Contains(f.param("response_type"), "code") || f.redirect == "" || strings.EqualFold(f.param("code_challenge_method"), "plain") {
		return
	}
	if m := metaFor(f, metas); m != nil && len(m.CodeChallengeMethods) > 0 &&
		!slices.ContainsFunc(m.CodeChallengeMethods, func(s string) bool { return strings.EqualFold(s, "plain") }) {
		return
	}
	a, err1 := getAnon(ctx, env, authorizeWith(f, nil))
	b, err2 := getAnon(ctx, env, authorizeWith(f, nil))
	if err1 != nil || err2 != nil || a.Response.StatusCode >= 400 {
		return
	}
	verifier := "yw" + strings.Repeat(inject.Letters(8), 6)
	ex, err := getAnon(ctx, env, authorizeWith(f, map[string]string{"code_challenge": verifier, "code_challenge_method": "plain"}))
	if err != nil {
		return
	}
	if loc := ex.Response.Header.Get("Location"); strings.Contains(loc, "error=") {
		return
	}
	if ok, _ := accepted(ex, inject.NewComparer(a, b), a, f.redirect, f.redirect); ok {
		ev := ex.Evidence()
		ev.Data = map[string]string{"client_id": f.clientID, "how": "the provider took a plain PKCE challenge (the verifier itself) for the client"}
		env.Emit(finding.Finding{RuleID: rulePKCEPlain, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: f.endpoint.String(), Method: http.MethodGet, Parameter: "code_challenge_method", ParameterIn: "query"},
			Key:      f.key(), Evidence: ev})
	}
}

// testPasswordGrant asks the token endpoint for a token for the client
// with a user's password (one that doesn't exist), and no client secret.
// "invalid_grant" (the user, not the grant, refused) means the client may
// use the password grant, and needs no secret to; a refused grant or an
// unauthenticated client says nothing.
func testPasswordGrant(ctx context.Context, env *engine.Env, f flow, metas []*metadata) {
	m := metaFor(f, metas)
	if m == nil || m.TokenEndpoint == "" || (len(m.GrantTypes) > 0 && !slices.Contains(m.GrantTypes, "password")) {
		return
	}
	body := url.Values{"grant_type": {"password"}, "client_id": {f.clientID}, "username": {"yw" + strings.ToLower(inject.Letters(10))},
		"password": {"Yw!" + inject.Token(14)}, "scope": {f.param("scope")}}
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, m.TokenEndpoint, strings.NewReader(body.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return
	}
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(ex.Body, &e) != nil || e.Error != "invalid_grant" {
		return
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"client_id": f.clientID, "token_endpoint": m.TokenEndpoint,
		"how": "the token endpoint judged a user's password for the client, with no client secret: the password grant is on for it"}
	env.Emit(finding.Finding{RuleID: rulePasswordGrant, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: m.TokenEndpoint, Method: http.MethodPost, Parameter: "grant_type", ParameterIn: "body"},
		Key:      f.key(), Evidence: ev})
}

// ownProvider reports metadata the target's site publishes: a provider on
// another site (Google's, GitHub's) isn't the site's to change.
func ownProvider(env *engine.Env, m *metadata) bool {
	u, err := url.Parse(m.url)
	if err != nil {
		return false
	}
	a, b := strings.ToLower(u.Hostname()), strings.ToLower(env.Target.Hostname())
	if a == b {
		return true
	}
	da, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	db, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && da == db
}

// publicKeyAuth are client authentication methods that use a key pair or
// a certificate, not a shared secret.
var publicKeyAuth = []string{"private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}

// hardening reports, for the site's own provider, defenses its metadata
// doesn't offer: the iss parameter (mix-up), required pushed authorization
// requests, sender-constrained tokens, and client authentication by key.
func hardening(env *engine.Env, m *metadata) {
	if !ownProvider(env, m) || m.AuthorizationEndpoint == "" {
		return
	}
	emit := func(rule, how string) {
		ev := m.ex.Evidence()
		ev.Data = map[string]string{"metadata": m.url, "how": how}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: m.url, Method: http.MethodGet}, Key: m.url, Evidence: ev})
	}
	if !m.IssParameter {
		emit(ruleNoIss, "authorization_response_iss_parameter_supported isn't true: authorization responses don't name "+
			"the issuer (RFC 9207), so a client using more than one provider can't tell them apart (mix-up)")
	}
	if !m.RequirePAR {
		emit(ruleNoPAR, "require_pushed_authorization_requests isn't true: authorization requests can still be sent "+
			"through the browser instead of pushed to the provider first (RFC 9126)")
	}
	if len(m.DPoPAlgs) == 0 && !m.TLSBoundToken {
		emit(ruleNoSenderBound, "neither dpop_signing_alg_values_supported nor tls_client_certificate_bound_access_tokens: "+
			"access tokens are bearer tokens, usable by whoever holds one (RFC 9449, RFC 8705)")
	}
	if len(m.TokenEndpointAuthTypes) > 0 && !slices.ContainsFunc(m.TokenEndpointAuthTypes, func(t string) bool {
		return slices.Contains(publicKeyAuth, t)
	}) {
		emit(ruleSharedSecretAuth, "token_endpoint_auth_methods_supported offers only "+strings.Join(m.TokenEndpointAuthTypes, ", ")+
			": clients authenticate with shared secrets, never a key pair or certificate (private_key_jwt, tls_client_auth)")
	}
}
