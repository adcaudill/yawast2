package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Sessions{}) }

const (
	ruleFixation  = "auth.session.fixation"
	ruleLogout    = "auth.session.logout"
	ruleStorage   = "auth.session.storage-kept"
	ruleNoSignOut = "auth.session.no-sign-out"
	ruleInStorage = "auth.session.token-in-storage"
	rulePwStorage = "auth.session.password-in-storage" //nolint:gosec // a rule ID, not a credential
)

// Sessions tests how the application handles the sessions it issues, in a
// session of its own (it signs in again, so the scan's session is never
// signed out):
//
//   - session fixation: cookies the browser had before signing in that
//     keep their values afterwards, and that alone are still signed in;
//   - sign-out: after clicking the application's sign-out control (and
//     seeing the browser signed out), the session from before still works;
//   - and the browser still holds a token in localStorage or
//     sessionStorage that it held signed in (ASVS V14.3.1);
//   - and, signed in, the browser's storage holds the password (ASVS
//     V14.3.3).
//
// Whether a request is signed in is decided on one page: --login-check-url
// (with --logged-in-match or --logged-out-match, if given), or the first of
// the page signing in led to and the target whose response with the session
// is stable and differs from the response without it. It runs last, after
// every other check, and needs --login-user and a browser.
type Sessions struct{}

func (Sessions) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.sessions",
		Name: "Session handling",
		Description: "Signs in again, in a session of its own, and checks that signing in issues a new session ID " +
			"(session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in " +
			"the browser's storage. Needs --login-user.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "browser", "session"},
		After:         []string{"http.websocket"},
		Rules:         []string{ruleFixation, ruleLogout, ruleStorage, ruleNoSignOut, ruleInStorage, rulePwStorage, ruleWSAfterSignOut},
	}
}

func (Sessions) Run(ctx context.Context, env *engine.Env) error {
	// Fixation and sign-out need a sign-in to repeat and a session to end:
	// credentials sent as they are have neither.
	acct := env.Settings.Auth.Primary()
	if !acct.Browser() {
		return nil
	}
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil // signing in failed; auth.login says why
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	// A browser context of its own: no cookies, so the sign-in page starts
	// a fresh visit, and the other tabs keep the scan's session.
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + ")")
		return nil
	}
	defer tab.Close()
	in, problem := signInTabWaiting(ctx, env, tab, acct)
	if problem != "" {
		env.Note("signing in again failed (" + problem + "); session handling not tested")
		return nil
	}
	o := findOracle(ctx, env, in)
	if o == nil {
		env.Note("no page whose response shows whether a request is signed in (set --login-check-url, and " +
			"--logged-in-match); session handling not tested")
		return nil
	}
	env.Note("signed in or not is judged on " + o.url)
	testFixation(ctx, env, in, o)
	testSignOut(ctx, env, tab, in, o, acct.Password())
	return nil
}

// passwordInput finds a password input in a page.
var passwordInput = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

// oracle tells signed-in responses from others, on one page.
type oracle struct {
	url      string
	in, out  *regexp.Regexp // --logged-in-match, --logged-out-match
	cmp      *inject.Comparer
	signedIn *httpx.Exchange
	// byStatus judges by status alone: the page refuses a visitor with no
	// session (a redirect, 401, or 403) and answers a signed-in one 200,
	// but differs in each session too much to compare (WordPress's admin,
	// full of nonces).
	byStatus bool
	// now fetches the page again: as a visitor, with the session the oracle
	// was found with, and as a visitor once more; nils where one failed.
	now func() (out, in, outAgain *httpx.Exchange)
}

func (o *oracle) get(ctx context.Context, env *engine.Env, s *httpx.Session) (*httpx.Exchange, error) {
	return env.HTTP.Get(httpx.WithSession(ctx, s), o.url)
}

// isSignedIn reports whether a response to the oracle's page is signed in.
func (o *oracle) isSignedIn(ex *httpx.Exchange) bool {
	if o.byStatus && o.in == nil {
		return ex.Response.StatusCode == http.StatusOK && !passwordInput.Match(ex.Body)
	}
	switch {
	case o.in != nil:
		return o.in.Match(ex.Body)
	case o.out != nil && o.out.Match(ex.Body):
		return false
	}
	return o.cmp.Same(ex, o.signedIn) || o.sameButTokens(ex, o.signedIn) || o.sameNow(ex)
}

// sameNow judges by the page as it is now, where it has changed since the
// oracle was found: what the scan's other checks add shows on many (the
// recent activity of BookStack's home page), and every session would read
// as signed out.
func (o *oracle) sameNow(ex *httpx.Exchange) bool {
	was := o.signedIn
	if o.now == nil || was == nil || ex.Response.StatusCode != was.Response.StatusCode || ex.Response.StatusCode >= 300 ||
		(passwordInput.Match(ex.Body) && !passwordInput.Match(was.Body)) || (codeInput.Match(ex.Body) && !codeInput.Match(was.Body)) {
		return false
	}
	out, in, outAgain := o.now()
	if out == nil || in == nil || outAgain == nil || in.Response.StatusCode != was.Response.StatusCode || o.cmp.Same(in, was) {
		return false // the session is over, or the page is what it was
	}
	if out.Response.StatusCode != in.Response.StatusCode && outAgain.Response.StatusCode == out.Response.StatusCode {
		// A visitor is refused: most of the page as a signed-in session
		// gets it is enough.
		return alike(ex.Body, in.Body) >= 0.8
	}
	// Anyone gets a page: it must tell the two apart, and not only by what
	// changes from one moment to the next.
	cmp := o.cmp.Clone().Learn(was, in)
	return cmp.Same(out, outAgain) && !cmp.Same(in, out) && !cmp.Same(ex, out) && cmp.Same(ex, in)
}

// alike is how much of two pages is the same, from 0 to 1: the tags, with
// the text after each, found in both.
func alike(a, b []byte) float64 {
	count := map[string]int{}
	pa, pb := bytes.Split(a, []byte("<")), bytes.Split(b, []byte("<"))
	for _, t := range pa {
		count[string(bytes.TrimSpace(t))]++
	}
	same := 0
	for _, t := range pb {
		if k := string(bytes.TrimSpace(t)); count[k] > 0 {
			count[k]--
			same++
		}
	}
	return float64(same) / float64(max(len(pa), len(pb)))
}

// tokenLike is a value a page renews on its own: a CSRF token, a nonce.
var tokenLike = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{20,}`)

// sameButTokens reports whether two answers are the same page once
// token-like values are taken out: Gitea renews its pages' CSRF token every
// few minutes, and a session signed in all along read as signed out once
// it had (with the page's timings in its footer, too much changed).
func (o *oracle) sameButTokens(a, b *httpx.Exchange) bool {
	if a == nil || b == nil || a.Response.StatusCode != b.Response.StatusCode || len(a.Body) == 0 {
		return false
	}
	ma, mb := *a, *b
	ma.Body, mb.Body = tokenLike.ReplaceAll(a.Body, nil), tokenLike.ReplaceAll(b.Body, nil)
	if bytes.Equal(ma.Body, a.Body) && bytes.Equal(mb.Body, b.Body) {
		return false // no tokens: the comparison stands
	}
	return o.cmp.Same(&ma, &mb)
}

// findOracle finds a page whose response tells whether a request is signed
// in.
func findOracle(ctx context.Context, env *engine.Env, in *signedIn) *oracle {
	var cfg auth.Check
	if p := env.Settings.Auth.Primary(); p != nil {
		cfg = p.Check // none yet while the scan registers its first account
	}
	var candidates []string
	if cfg.URL != "" {
		if u, err := env.Target.Parse(cfg.URL); err == nil {
			candidates = append(candidates, u.String())
		}
	} else {
		if u, err := url.Parse(in.landing); err == nil && strings.EqualFold(u.Host, env.Target.Host) && u.Path != in.page.Path {
			candidates = append(candidates, u.String())
		}
		candidates = append(candidates, env.Target.String())
		// The app's own requests once signed in (a single-page app's API,
		// whose pages anyone may load: Ghost's users/me).
		candidates = append(candidates, in.gets...)
		// Last, the usual account pages: a site whose other pages are the
		// same to anyone (Wiki.js, readable by guests) refuses its
		// profile page to a visitor.
		for _, p := range accountPaths {
			if u, err := env.Target.Parse(p); err == nil {
				candidates = append(candidates, u.String())
			}
		}
	}
	seen := map[string]bool{}
	for i := 0; i < len(candidates); i++ {
		c := candidates[i]
		if seen[c] || ctx.Err() != nil {
			continue
		}
		seen[c] = true
		o := &oracle{url: c, in: cfg.LoggedIn.Re(), out: cfg.LoggedOut.Re()}
		a, err1 := o.get(ctx, env, in.session)
		// A step signing in passes through (OpenProject's
		// /two_factor_authentication/request, which sends a signed-in
		// account on to /): the page it leads to is the one to judge, next.
		if err1 == nil && a.Response.StatusCode >= 300 && a.Response.StatusCode < 400 && cfg.URL == "" {
			if next, err := a.Request.URL.Parse(a.Response.Header.Get("Location")); err == nil && a.Response.Header.Get("Location") != "" &&
				strings.EqualFold(next.Host, env.Target.Host) && !signInPath.MatchString(next.Path) {
				candidates = slices.Insert(candidates, i+1, next.String())
			}
			continue
		}
		b, err2 := o.get(ctx, env, in.session)
		n, err3 := o.get(ctx, env, nil)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		// A server error isn't a signed-in page (a sign-in left half done,
		// on a step that failed).
		if a.Response.StatusCode >= 500 || b.Response.StatusCode >= 500 {
			continue
		}
		o.cmp, o.signedIn = inject.NewComparer(a, b), a
		if o.isSignedIn(a) && o.isSignedIn(b) && !o.isSignedIn(n) {
			o.now = func() (out, now, outAgain *httpx.Exchange) {
				out, _ = o.get(ctx, env, nil)
				now, _ = o.get(ctx, env, in.session)
				outAgain, _ = o.get(ctx, env, nil)
				return out, now, outAgain
			}
			return o
		}
	}
	return nil
}

// accountPaths are pages only a signed-in user is served, on many sites.
var accountPaths = []string{"/profile", "/account", "/p", "/me", "/settings", "/user/settings", "/my/account", "/settings/profile"}

// testFixation sends only the cookies that kept their values through
// signing in: if that is still signed in, the session ID the visitor had
// before signing in is the signed-in session, and whoever planted it (a
// link, a subdomain's cookie, a shared computer) shares the session.
func testFixation(ctx context.Context, env *engine.Env, in *signedIn, o *oracle) {
	after := cookieMap(in.session.Cookie)
	var kept []string
	for name, v := range in.before {
		if v != "" && after[name] == v {
			kept = append(kept, name)
		}
	}
	if len(kept) == 0 {
		return // signing in replaced or added every cookie
	}
	slices.Sort(kept)
	parts := make([]string, 0, len(kept))
	secrets := make([]string, 0, len(kept))
	for _, name := range kept {
		parts = append(parts, name+"="+after[name])
		secrets = append(secrets, after[name])
	}
	ex, err := o.get(ctx, env, &httpx.Session{Cookie: strings.Join(parts, "; "), Secrets: secrets})
	if err != nil || !o.isSignedIn(ex) {
		return
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"cookies": strings.Join(kept, ", "), "checked_at": o.url,
		"how": "the cookies set before signing in kept their values, and sent alone they are signed in"}
	env.Emit(finding.Finding{RuleID: ruleFixation, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: in.page.String(), Method: "POST"}, Key: strings.Join(kept, ", "), Evidence: ev})
}

// testSignOut clicks the application's sign-out control, checks that the
// browser is signed out, then replays the session from before.
func testSignOut(ctx context.Context, env *engine.Env, tab *browser.Tab, in *signedIn, o *oracle, password string) {
	// The site's sockets that go by the session, as they answer it now.
	socks := socketBaselines(ctx, env, in)
	var so *browser.SignOut
	var stored []browser.StorageEntry // the browser's storage, signed in
	var searched []string             // pages searched, without an error, and with no control
	failed := false
	for _, page := range slices.Compact([]string{in.landing, o.url, env.Target.String()}) {
		if page == "" || ctx.Err() != nil {
			continue
		}
		if err := tab.Navigate(ctx, page); err != nil {
			failed = true
			continue
		}
		stored, _ = tab.Storage()
		s, err := tab.ClickSignOut(ctx)
		switch {
		case err != nil:
			failed = true
		case s != nil:
			so = s
		default:
			searched = append(searched, page)
		}
		if so != nil {
			break
		}
	}
	tokenInStorage(env, in, stored)
	passwordInStorage(env, password, stored)
	if so == nil {
		env.Note("no sign-out control (a link or button labeled sign out, log out, or log off) found; signing out not tested")
		// Only pages searched in full count: one that failed to load says
		// nothing.
		if len(searched) > 0 && !failed {
			env.Emit(finding.Finding{RuleID: ruleNoSignOut, Confidence: finding.ConfidenceTentative,
				Location: finding.Location{URL: searched[0]}, Key: "sign-out",
				Evidence: finding.Evidence{Data: map[string]string{"pages": strings.Join(searched, ", "),
					"how": "no link or button labeled sign out, log out, or log off on these signed-in pages, in the browser"}}})
		}
		return
	}
	// The click must have done something, and left the browser signed out.
	var answered []string
	for _, r := range so.Requests {
		if r.Status >= 200 && r.Status < 400 {
			answered = append(answered, fmt.Sprintf("%s %s (%d)", r.Method, r.URL, r.Status))
		}
	}
	cookie, _, _ := tab.Cookies(env.Target)
	browserNow, err := o.get(ctx, env, &httpx.Session{Cookie: cookie, Secrets: secretsOf(cookie)})
	if len(answered) == 0 || err != nil || o.isSignedIn(browserNow) {
		env.Note("clicking " + so.Control + " did not sign the browser out; signing out not tested")
		return
	}
	testStorageKept(ctx, env, tab, in, so, stored)
	ex, err := o.get(ctx, env, in.session)
	if err != nil || !o.isSignedIn(ex) {
		// The session ended, for the site's pages: and for its sockets?
		testSocketsAfterSignOut(ctx, env, socks, in, so.Control)
		return
	}
	kind := "cookie"
	if in.session.Headers.Get("Authorization") != "" {
		kind = "bearer token"
		if in.session.Cookie != "" {
			kind = "cookie and bearer token"
		}
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"signed_out_with": so.Control, "sign_out_requests": strings.Join(answered, ", "),
		"checked_at": o.url, "session": kind}
	// Which of the session's cookies still sign in alone: the session's own
	// may have ended while a remember-me cookie hasn't (Kimai's
	// KIMAI_REMEMBER, which signing out doesn't revoke).
	if parts := strings.Split(in.session.Cookie, ";"); len(parts) > 1 {
		var alone []string
		for _, part := range parts {
			part = strings.TrimSpace(part)
			name, _, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			if one, err := o.get(ctx, env, &httpx.Session{Cookie: part, Secrets: secretsOf(part)}); err == nil && o.isSignedIn(one) {
				alone = append(alone, name)
			}
		}
		if len(alone) > 0 {
			ev.Data["still_signed_in_alone"] = strings.Join(alone, ", ")
		}
	}
	at := signOutAt(so)
	env.Emit(finding.Finding{RuleID: ruleLogout, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: at.URL, Method: at.Method}, Evidence: ev})
}

// signOutAt is where a sign-out finding goes: the first request that looks
// like signing out, or else the first the click made.
func signOutAt(so *browser.SignOut) browser.Request {
	for _, r := range so.Requests {
		if signOutURL.MatchString(r.URL) {
			return r
		}
	}
	return so.Requests[0]
}

// jwtValue finds a JSON Web Token in a stored value (alone, or in JSON).
var jwtValue = regexp.MustCompile(`eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*`)

// storedToken says which token a stored value holds: one of the session's
// own (its cookie values, its bearer token), or a JSON Web Token.
// identifierCookie names a cookie signing in sets that says who the user
// is, not a credential (Mattermost's MMUSERID, readable by its scripts by
// design): its value in storage isn't a token.
var identifierCookie = regexp.MustCompile(`(?i)user_?id$|^uid$|_uid$|user_?name$|^login$|email|locale|lang|theme|timezone|^tz$`)

func storedToken(v string, in *signedIn) string {
	if bearer := strings.TrimSpace(strings.TrimPrefix(in.session.Headers.Get("Authorization"), "Bearer ")); len(bearer) >= 16 &&
		strings.Contains(v, bearer) {
		return "the session's bearer token"
	}
	for name, c := range cookieMap(in.session.Cookie) {
		if len(c) >= 16 && strings.Contains(v, c) && !identifierCookie.MatchString(name) {
			return "the value of the session cookie " + name
		}
	}
	if jwtValue.MatchString(v) {
		return "a JSON Web Token"
	}
	return ""
}

// testStorageKept looks, after signing out, for tokens the browser kept in
// localStorage or sessionStorage: ones it held signed in (stored), still
// there. Whoever uses the browser next can read them, as can any script on
// the site. Names and preferences an app keeps on purpose aren't tokens,
// and aren't reported.
func testStorageKept(ctx context.Context, env *engine.Env, tab *browser.Tab, in *signedIn, so *browser.SignOut, stored []browser.StorageEntry) {
	if len(stored) == 0 {
		return
	}
	// Storage belongs to an origin: read the target's, going back to it if
	// signing out ended elsewhere (an identity provider).
	same := func(loc string) bool {
		u, err := url.Parse(loc)
		return err == nil && strings.EqualFold(u.Scheme, env.Target.Scheme) && strings.EqualFold(u.Host, env.Target.Host)
	}
	if _, loc, err := tab.Snapshot(); err != nil || !same(loc) {
		if err := tab.Navigate(ctx, env.Target.String()); err != nil {
			return
		}
		if _, loc, err := tab.Snapshot(); err != nil || !same(loc) {
			env.Note("after signing out the browser was not on the site; its storage was not checked")
			return
		}
	}
	after, err := tab.Storage()
	if err != nil {
		return
	}
	was := map[string]bool{}
	for _, e := range stored {
		was[e.Area+"\x00"+e.Key] = true
	}
	clear := "none"
	for _, r := range so.Requests {
		if r.ClearSiteData != "" {
			clear = r.ClearSiteData
		}
	}
	var kept []string
	var first browser.StorageEntry
	var kind string
	for _, e := range after {
		k := storedToken(e.Value, in)
		if k == "" || !was[e.Area+"\x00"+e.Key] {
			continue
		}
		if kind == "" {
			first, kind = e, k
		}
		kept = append(kept, e.Area+"."+e.Key)
	}
	if kind == "" {
		return
	}
	at := signOutAt(so)
	env.Emit(finding.Finding{RuleID: ruleStorage, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: at.URL, Method: at.Method},
		Evidence: finding.Evidence{Highlight: first.Key, Data: map[string]string{
			"signed_out_with": so.Control, "kept": strings.Join(kept, ", "), "token": kind,
			"value": mask(first.Value), "clear_site_data": clear}}})
}

// mask shows the start of a stored token, enough to recognize it.
func mask(v string) string {
	if len(v) <= 12 {
		return strings.Repeat("*", len(v))
	}
	return v[:12] + "…"
}

// signOutURL recognizes sign-out URLs.
var signOutURL = regexp.MustCompile(`(?i)(?:log|sign)[_-]?(?:out|off)`)

func secretsOf(cookie string) []string {
	var out []string
	for _, v := range cookieMap(cookie) {
		out = append(out, v)
	}
	return out
}

// tokenInStorage reports a session token or JSON Web Token the site keeps
// in localStorage or sessionStorage while signed in: any script that runs
// on the site (an XSS flaw, a compromised library) can read it, where an
// HttpOnly cookie it couldn't.
func tokenInStorage(env *engine.Env, in *signedIn, stored []browser.StorageEntry) {
	var keys []string
	kind := ""
	for _, e := range stored {
		if k := storedToken(e.Value, in); k != "" {
			keys = append(keys, e.Area+"."+e.Key)
			if kind == "" {
				kind = k
			}
		}
	}
	if len(keys) == 0 {
		return
	}
	env.Emit(finding.Finding{RuleID: ruleInStorage, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: env.Target.String()}, Key: "token-in-storage",
		Evidence: finding.Evidence{Highlight: keys[0], Data: map[string]string{"kept": strings.Join(keys, ", "), "token": kind}}})
}

// minStoredPassword is the shortest password looked for in storage: a
// shorter one is found in values by chance.
const minStoredPassword = 6

// passwordInStorage reports the account's password in localStorage or
// sessionStorage while signed in, as it is, URL encoded, or in Base64 (ASVS
// V14.3.3): any script on the site reads it there, and it outlives the
// session.
func passwordInStorage(env *engine.Env, password string, stored []browser.StorageEntry) {
	keys := holding(password, stored)
	if len(keys) == 0 {
		return
	}
	env.Emit(finding.Finding{RuleID: rulePwStorage, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: env.Target.String()}, Key: "password-in-storage",
		Evidence: finding.Evidence{Highlight: keys[0], Data: map[string]string{"kept": strings.Join(keys, ", "),
			"how": "signed in, the browser's storage holds the account's password"}}})
}

// holding lists the storage entries (area.key) that hold password.
func holding(password string, stored []browser.StorageEntry) []string {
	if len(password) < minStoredPassword {
		return nil
	}
	var keys []string
	for _, e := range stored {
		for _, d := range storedDecodings(e.Value) {
			if strings.Contains(d, password) {
				keys = append(keys, e.Area+"."+e.Key)
				break
			}
		}
	}
	return keys
}

// storedDecodings returns a stored value as is, URL decoded, and Base64
// decoded (either alphabet, padded or not), and the same for each string
// in it that is JSON.
func storedDecodings(v string) []string {
	out := []string{v}
	if u, err := url.QueryUnescape(v); err == nil && u != v {
		out = append(out, u)
	}
	// A JSON object's strings: an encoded password inside a stored object.
	var doc any
	if json.Unmarshal([]byte(v), &doc) == nil {
		var walk func(any)
		walk = func(x any) {
			switch t := x.(type) {
			case string:
				out = append(out, t)
			case []any:
				for _, e := range t {
					walk(e)
				}
			case map[string]any:
				for _, e := range t {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	for _, s := range slices.Clone(out) {
		s = strings.TrimSpace(s)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil {
				out = append(out, string(b))
				break
			}
		}
	}
	return out
}
