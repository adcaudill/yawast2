package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(AccountSecurity{}) }

const (
	ruleNoSessionList   = "auth.session.no-session-list"
	ruleMFANotOffered   = "auth.mfa.not-offered"
	ruleNoGrantRevoking = "auth.oauth.no-grant-revocation"
)

// AccountSecurity looks, in what a signed-in scan saw (its pages' text
// and links, the addresses crawled, a single-page app's routes and the
// requests its scripts made), for the account features OWASP ASVS asks
// for, and reports those it never saw, tentatively (a page the crawl
// didn't reach may hold them):
//
//   - a list of the account's sessions, to end them (V7.5.2);
//   - a second factor to set up: an authenticator app, a security key, a
//     passkey (V6.3.3);
//   - on a site that is an OAuth authorization server, a page of the
//     applications the user authorized, or its tokens, to revoke them
//     (V10.4.9).
type AccountSecurity struct{}

func (AccountSecurity) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.account-security",
		Name: "Account security features",
		Description: "From a signed-in crawl (and the usual account pages, fetched signed in), reports no list of the account's " +
			"sessions, no second factor to set up, and, on an OAuth authorization server, no page to revoke the applications or " +
			"tokens a user authorized (each tentative).",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		After:         []string{"auth.sessions", "auth.totp"},
		Tags:          []string{"auth"},
		Rules:         []string{ruleNoSessionList, ruleMFANotOffered, ruleNoGrantRevoking},
	}
}

var (
	// sessionListWords: a page of the account's sessions or devices.
	sessionListWords = regexp.MustCompile(`(?i)\b(active|current|your|open|browser|other|web) sessions\b|\bsigned[- ]in devices\b|\bdevice activity\b|` +
		`\bwhere you'?re (signed|logged) in\b|\b(log|sign) ?out (of )?(all )?(other|your other) (sessions|devices|browsers)\b|` +
		`\b(log|sign) ?out everywhere\b|\bmanage (your )?(sessions|devices)\b|\brecent (devices|sign-?ins)\b|\bdevices? (&|and) sessions\b|\bsessions management\b`)
	sessionListPath = regexp.MustCompile(`(?i)(device[-_]?activity|active[-_]?sessions|/(users?/me|me|my|account|accounts|profile|self|settings|security)/(sessions|devices)\b)`)
	// mfaWords: a second factor to set up.
	mfaWords = regexp.MustCompile(`(?i)\btwo[- ]?factor\b|\b2fa\b|\bmulti[- ]?factor\b|\bmfa\b|\bauthenticator( app)?\b|\bsecurity keys?\b|\bpasskeys?\b|` +
		`\bone[- ]time (password|code)s?\b|\btotp\b|\btwo[- ]step\b|\b2-step\b|\bwebauthn\b`)
	mfaPath = regexp.MustCompile(`(?i)(2fa|two[-_]?factor|/mfa\b|totp|webauthn|passkeys?|security[-_]?keys?|/otp\b|signing-in)`)
	// grantWords: the applications a user authorized, or its tokens.
	grantWords = regexp.MustCompile(`(?i)\bauthori[sz]ed (applications|apps|oauth|integrations)\b|\bconnected (apps|applications|accounts)\b|` +
		`\bthird[- ]party (apps|applications|access)\b|\bapp(lication)? (permissions|authori[sz]ations)\b|\b(personal )?access tokens?\b|` +
		`\brevoke access\b|\bremove access\b|\bapplications? (with|that have) access\b`)
	grantPath = regexp.MustCompile(`(?i)/(applications|authorized[-_]?apps|authorizations|grants|consents|connected[-_]?apps|tokens|access[-_]?tokens)\b`)
)

func (AccountSecurity) Run(ctx context.Context, env *engine.Env) error {
	if _, signedIn := engine.Get(env.KB, facts.Session); !signedIn {
		return nil
	}
	seen := whatWasSeen(env)
	seen.visitAccountPages(ctx, env)
	at := finding.Location{URL: env.Target.String()}
	note := func(rule, key, how string) {
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceTentative, Location: at, Key: key,
			Evidence: finding.Evidence{Data: map[string]string{"pages": strconv.Itoa(seen.pages), "how": how}}})
	}
	// The session list may be drawn by a single-page app's script from a
	// menu (Mattermost's "View and Log Out of Active Sessions"): its text
	// in the site's scripts counts. Not for a second factor, whose screens
	// ship in a bundle even when the site has it turned off.
	if !seen.has(sessionListWords, sessionListPath) && !sessionListWords.Match(seen.scripts) && sessionAPISeen(ctx, env) == "" {
		note(ruleNoSessionList, "sessions", "the signed-in crawl saw no list of the account's sessions or devices to end them")
	}
	if !secondFactorSeen(env) && !seen.has(mfaWords, mfaPath) {
		note(ruleMFANotOffered, "mfa", "the signed-in crawl saw no second factor to set up (an authenticator app, a security key, a passkey)")
	}
	if issuer := ownAuthorizationServer(ctx, env); issuer != "" && !seen.has(grantWords, grantPath) {
		env.Emit(finding.Finding{RuleID: ruleNoGrantRevoking, Confidence: finding.ConfidenceTentative, Location: at, Key: "grants",
			Evidence: finding.Evidence{Data: map[string]string{"issuer": issuer, "pages": strconv.Itoa(seen.pages),
				"how": "the site is an OAuth authorization server, and the signed-in crawl saw no page of the applications a user authorized, or of its tokens, to revoke them"}}})
	}
	return nil
}

// seenText is what a signed-in scan saw: text, and addresses.
type seenText struct {
	text    strings.Builder
	paths   []string
	pages   int
	scripts []byte // the site's own scripts
	crawled map[string]bool
}

// accountPages are the usual pages of an account's settings, fetched
// signed in when the crawl didn't reach them: a page no link a visitor
// lands on leads to (Joomla's profile editor, where its second factor
// is) is often one of these.
var accountPages = []string{"/account", "/settings", "/profile", "/account/settings", "/settings/account", "/settings/security",
	"/user/settings", "/users/edit", "/user/edit", "/profile/edit", "/account/edit", "/account/security", "/me", "/my-account",
	"/my/account", "/user/profile", "/settings/profile", "/security", "/p", "/index.php?option=com_users&view=profile&layout=edit",
	"/index.php/component/users/profile?layout=edit",
	// django-allauth's second factor and sessions; Nextcloud's security
	// settings; OpenProject's sessions.
	"/accounts/2fa/", "/accounts/mfa/", "/accounts/sessions/", "/settings/user/security", "/my/sessions"}

// signInButton is a sign-in form's button.
var signInButton = regexp.MustCompile(`(?is)<(button|input)[^>]*>?[^<]{0,40}\b(log ?in|sign ?in)\b`)

// onlySignIn says a page is a sign-in form (one password input, and a
// button that signs in), not an account's settings, which may have
// password inputs of their own (a profile's new password).
func onlySignIn(body []byte) bool {
	return len(passwordInput.FindAllIndex(body, -1)) == 1 && signInButton.Match(body)
}

// sessionAPIs are the APIs that list the signed-in user's sessions, in
// products whose list is drawn by a script only when a menu opens
// (Mattermost's "View and Log Out of Active Sessions"): one answering
// with JSON is the list.
var sessionAPIs = []string{"/api/v4/users/me/sessions", "/api/v1/users/me/sessions", "/api/user/sessions", "/api/me/sessions",
	"/api/account/sessions", "/api/sessions", "/api/access-tokens"}

// sessionAPISeen says one of sessionAPIs answers the scan's session with
// JSON.
func sessionAPISeen(ctx context.Context, env *engine.Env) string {
	for _, p := range sessionAPIs {
		u, err := env.Target.Parse(p)
		if err != nil || ctx.Err() != nil {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		req.Header.Set("X-Requested-With", "XMLHttpRequest") // what an app's own script sends (Mattermost asks for it)
		req.Header.Set("Accept", "application/json")
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(ex.Response.Header.Get("Content-Type"), "json") {
			continue
		}
		var v any
		if json.Unmarshal(ex.Body, &v) != nil {
			continue
		}
		switch t := v.(type) {
		case []any:
			return u.String()
		case map[string]any:
			if _, ok := t["sessions"]; ok {
				return u.String()
			}
			// A JSON:API list of the user's tokens and sessions (Flarum's
			// /api/access-tokens).
			if _, ok := t["data"].([]any); ok && strings.Contains(p, "token") {
				return u.String()
			}
		}
	}
	return ""
}

// visitAccountPages fetches, signed in, the usual account pages the crawl
// didn't, and adds the text of those that aren't a sign-in form.
func (s *seenText) visitAccountPages(ctx context.Context, env *engine.Env) {
	for _, p := range accountPages {
		u, err := env.Target.Parse(p)
		if err != nil || s.crawled[u.String()] || ctx.Err() != nil {
			continue
		}
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(ex.Response.Header.Get("Content-Type"), "html") ||
			onlySignIn(ex.Body) {
			continue
		}
		s.paths = append(s.paths, u.Path)
		s.text.WriteString(visibleText(string(ex.Body)))
		s.text.WriteString("\n")
		// A list a script draws: its container, named for what it holds
		// (Nextcloud's id="security-authtokens", its "app_tokens" state).
		if sessionContainer.Match(ex.Body) {
			s.text.WriteString("active sessions\n")
		}
	}
}

// sessionContainer is an element named for the account's sessions,
// devices, or sign-in tokens, in an account page's markup.
var sessionContainer = regexp.MustCompile(`(?i)\b(id|class|data-[\w-]+)\s*=\s*["'][^"']*\b(sessions|session-list|devices|authtokens|auth-tokens|app_tokens)\b`)

func (s *seenText) has(words, path *regexp.Regexp) bool {
	if words.MatchString(s.text.String()) {
		return true
	}
	for _, p := range s.paths {
		if path.MatchString(p) {
			return true
		}
	}
	return false
}

// whatWasSeen gathers the pages' visible text and links' text, the
// addresses crawled and linked, a single-page app's routes, and the
// requests its scripts made, on the target's host.
func whatWasSeen(env *engine.Env) *seenText {
	s := &seenText{crawled: map[string]bool{}}
	host := env.Target.Hostname()
	addPath := func(u *url.URL) {
		if u != nil && strings.EqualFold(u.Hostname(), host) {
			s.paths = append(s.paths, u.Path+"#"+u.Fragment)
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		s.pages++
		s.crawled[ex.Request.URL.String()] = true
		addPath(ex.Request.URL)
		if !strings.Contains(ex.Response.Header.Get("Content-Type"), "html") {
			continue
		}
		body := ex.Body
		if len(body) > 512<<10 {
			body = body[:512<<10]
		}
		s.text.WriteString(visibleText(string(body)))
		s.text.WriteString("\n")
	}
	s.paths = append(s.paths, engine.Slice(env.KB, facts.LinkedPaths)...)
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if strings.EqualFold(ex.Request.URL.Hostname(), host) && len(s.scripts) < 32<<20 {
			s.scripts = append(s.scripts, ex.Body...)
		}
	}
	for _, r := range engine.Slice(env.KB, facts.ClientRoutes) {
		addPath(r.URL)
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if u, err := url.Parse(r.URL); err == nil {
			addPath(u)
		}
	}
	return s
}

// secondFactorSeen says the scan saw a second factor already: an account
// signed in with a code or a passkey, or the scan set one up.
func secondFactorSeen(env *engine.Env) bool {
	cfg := env.Settings.Auth
	if cfg == nil {
		return false
	}
	for _, a := range cfg.Accounts {
		if a.Passkey != nil || a.TOTPEnrollment != nil || (a.Form != nil && (a.Form.TOTP != nil || a.Form.Passkey != nil)) {
			return true
		}
	}
	return false
}

// ownAuthorizationServer returns the issuer of the OAuth authorization
// server the target is (its discovery document, on its own host, at one
// of the target's path prefixes), or "".
func ownAuthorizationServer(ctx context.Context, env *engine.Env) string {
	u := env.Target
	origin := u.Scheme + "://" + u.Host
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := len(segs); i >= 0 && ctx.Err() == nil; i-- {
		prefix := ""
		if i > 0 && segs[0] != "" {
			prefix = "/" + strings.Join(segs[:i], "/")
		}
		for _, cand := range []string{origin + prefix + "/.well-known/openid-configuration", origin + "/.well-known/oauth-authorization-server" + prefix} {
			ex, err := env.HTTP.Get(httpx.Anonymous(ctx), cand)
			if err != nil || ex.Response.StatusCode != http.StatusOK {
				continue
			}
			var m struct {
				Issuer                string `json:"issuer"`
				AuthorizationEndpoint string `json:"authorization_endpoint"`
			}
			if json.Unmarshal(ex.Body, &m) != nil || m.AuthorizationEndpoint == "" {
				continue
			}
			if iu, err := url.Parse(m.Issuer); err == nil && strings.EqualFold(iu.Hostname(), u.Hostname()) {
				return m.Issuer
			}
		}
	}
	return ""
}
