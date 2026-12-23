package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
)

// halfSession is a sign-in stopped at the second factor: the password
// given, the code (or security key) still asked for.
type halfSession struct {
	// sessions are what the browser could send then: its cookies, and
	// those with each token the site had already handed out (in an answer
	// to the sign-in, or in the browser's storage).
	sessions []*httpx.Session
	cookie   string
	// answers are the bodies of the sign-in's answers, and the page asking
	// for the code.
	answers []string
}

var errAtPrompt = errors.New("stopped at the code prompt")

// maxHalfTokens bounds the tokens tried from a sign-in stopped halfway.
const maxHalfTokens = 4

// halfSignIn signs acct in on tab with the password only, stopping at the
// prompt for the second factor, where the tab stays: nil if the site
// asked for none.
func halfSignIn(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account) *halfSession {
	var attempt *browser.LoginAttempt
	var half *halfSession
	a := *acct
	if a.Form != nil && a.Form.Passkey != nil {
		f := *a.Form
		f.Passkey = nil
		a.Form = &f
	}
	ctx = context.WithValue(ctx, attemptKey{}, &attempt)
	_, problem := signInWith(withCode(ctx, func(context.Context) (string, error) {
		half = readHalf(env, tab, attempt)
		return "", errAtPrompt
	}), env, tab, &a, a.User(), a.Password(), false)
	if half == nil && problem != "" && attempt != nil && attempt.KeyAsked {
		half = readHalf(env, tab, attempt) // a security key, not a code
	}
	return half
}

// readHalf reads what the browser holds at the prompt.
func readHalf(env *engine.Env, tab *browser.Tab, attempt *browser.LoginAttempt) *halfSession {
	h := &halfSession{}
	h.cookie, _, _ = tab.Cookies(env.Target)
	var tokens []string
	add := func(ts ...string) {
		for _, t := range ts {
			if len(tokens) < maxHalfTokens && !slices.Contains(tokens, t) {
				tokens = append(tokens, t)
			}
		}
	}
	if attempt != nil {
		for _, r := range attempt.Requests {
			for k, v := range r.Headers {
				if scheme, tok, ok := strings.Cut(v, " "); ok && strings.EqualFold(k, "Authorization") && strings.EqualFold(scheme, "Bearer") {
					add(tok)
				}
			}
			if b := tab.ResponseBody(r); b != "" {
				h.answers = append(h.answers, b)
				add(tokensIn([]byte(b))...)
			}
		}
	}
	if html, _, err := tab.Snapshot(); err == nil {
		h.answers = append(h.answers, html)
	}
	if stored, err := tab.Storage(); err == nil {
		for _, e := range stored {
			add(tokensIn([]byte(e.Value))...)
			if accessTokenName.MatchString(e.Key) && accessTokenValue.MatchString(e.Value) {
				add(strings.Trim(e.Value, `"`))
			}
		}
	}
	if h.cookie != "" {
		h.sessions = append(h.sessions, &httpx.Session{Cookie: h.cookie, Secrets: cookieValues(h.cookie)})
	}
	for _, tok := range tokens {
		h.sessions = append(h.sessions, bearerSession(h.cookie, tok))
	}
	return h
}

func bearerSession(cookie, token string) *httpx.Session {
	return &httpx.Session{Cookie: cookie, Headers: http.Header{"Authorization": {"Bearer " + token}},
		Secrets: append(cookieValues(cookie), token)}
}

var (
	// accessTokenName names what holds an access token: in JSON, and in the
	// browser's storage. A token for the second step alone
	// (mfa_token, challenge) may be tried too: it opens nothing.
	accessTokenName  = regexp.MustCompile(`(?i)^(access[-_]?token|id[-_]?token|auth[-_]?token|token|jwt|bearer|session[-_]?token|session|api[-_]?key)$`)
	accessTokenValue = regexp.MustCompile(`^"?[A-Za-z0-9_\-.+/=]{16,}"?$`)
)

// tokensIn returns the tokens a JSON document holds, by their names.
func tokensIn(body []byte) []string {
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	var out []string
	var walk func(name string, v any, depth int)
	walk = func(name string, v any, depth int) {
		if depth > 6 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			names := make([]string, 0, len(x))
			for k := range x {
				names = append(names, k)
			}
			slices.Sort(names)
			for _, k := range names {
				walk(k, x[k], depth+1)
			}
		case []any:
			for _, e := range x {
				walk(name, e, depth+1)
			}
		case string:
			if accessTokenName.MatchString(name) && accessTokenValue.MatchString(x) && !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	walk("", doc, 0)
	return out
}

// sendHeld sends a request held in the browser, with body in place of its
// own (and rawURL and cookie, when given), without the scan's session, and
// returns the answer and the sessions it may have started: the browser's
// cookies with those the answer set, and with each token it gave.
func sendHeld(ctx context.Context, env *engine.Env, h *browser.Held, rawURL, cookie string, body []byte) (*httpx.Exchange, []*httpx.Session, error) {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), h.Method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header = h.Header.Clone()
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	c := mergeCookies(cookie, ex.Response.Header.Values("Set-Cookie"))
	var out []*httpx.Session
	for _, tok := range tokensIn(ex.Body) {
		if len(out) < maxHalfTokens {
			out = append(out, bearerSession(c, tok))
		}
	}
	s := &httpx.Session{Cookie: c, Secrets: cookieValues(c)}
	if a := h.Header.Get("Authorization"); a != "" {
		s.Headers = http.Header{"Authorization": {a}}
		s.Secrets = append(s.Secrets, a)
	}
	return ex, append(out, s), nil
}

// privatePage is a page only a signed-in session is served, by its status:
// a visitor is refused it, or sent to sign in.
type privatePage struct {
	url  string
	full *httpx.Exchange // as the signed-in session gets it
}

// maxPrivatePages bounds the pages a half signed-in session is tried on.
const maxPrivatePages = 10

// maxPrivateTried bounds the pages looked at to find them.
const maxPrivateTried = 40

// privatePages finds pages, and API calls, that full is served and a
// visitor isn't: the page that tells signed in from not, what the app's
// scripts asked for once signed in, the settings pages (extra), those the
// crawl reached, and the usual account pages. Each part of a site guards
// itself: its pages may wait for the second factor where its API doesn't.
func privatePages(ctx context.Context, env *engine.Env, full *signedIn, extra ...string) []privatePage {
	cands := slices.Clone(extra)
	cands = append(cands, full.landing)
	cands = append(cands, full.gets...)
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method == http.MethodGet {
			cands = append(cands, r.URL)
		}
	}
	for _, p := range slices.Concat(accountPaths, whoAmIPaths) {
		if u, err := env.Target.Parse(p); err == nil {
			cands = append(cands, u.String())
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		cands = append(cands, ex.Request.URL.String())
	}
	var out []privatePage
	seen, shapes := map[string]bool{}, map[string]int{}
	for _, c := range cands {
		u, err := url.Parse(c)
		if err != nil || c == "" || len(seen) >= maxPrivateTried || len(out) >= maxPrivatePages || ctx.Err() != nil {
			continue
		}
		u.Fragment = ""
		// Two pages of a kind (/orders/1, /orders/2) show the same thing.
		shape := digits.ReplaceAllString(u.Path, "N")
		if seen[u.String()] || shapes[shape] >= 2 || !strings.EqualFold(u.Host, env.Target.Host) || signInPath.MatchString(u.Path) {
			continue
		}
		seen[u.String()] = true
		shapes[shape]++
		n, err := env.HTTP.Get(httpx.WithSession(ctx, nil), u.String())
		if err != nil || !refusedVisitor(n) {
			continue
		}
		a, err := env.HTTP.Get(httpx.WithSession(ctx, full.session), u.String())
		if err != nil || a.Response.StatusCode != http.StatusOK || codeInput.Match(a.Body) {
			continue
		}
		// A settings page may ask for the password (to turn the second
		// factor off, say); a page that asks as it does a visitor is the
		// sign-in form.
		if passwordInput.Match(a.Body) && formsOf(a) == formsOf(n) {
			continue
		}
		out = append(out, privatePage{url: u.String(), full: a})
	}
	return out
}

var digits = regexp.MustCompile(`\d+`)

// whoAmIPaths are API calls that answer with the caller's own account.
var whoAmIPaths = []string{"/api/v1/user", "/api/user", "/api/me", "/api/v1/me", "/api/users/me", "/api/v1/users/me",
	"/api/v4/users/me", "/users/me", "/wp-json/wp/v2/users/me", "/users/current.json", "/api/profile", "/api/account"}

func refusedVisitor(ex *httpx.Exchange) bool {
	c := ex.Response.StatusCode
	return c == http.StatusUnauthorized || c == http.StatusForbidden || (c >= 300 && c < 400) ||
		(c == http.StatusOK && passwordInput.Match(ex.Body))
}

// codeInput is a page's input for a one-time code.
var codeInput = regexp.MustCompile(`(?i)<input[^>]+(one-time-code|(name|id)\s*=\s*["']?[\w-]*(otp|2fa|mfa|two.?factor|passcode|verification.?code|auth.?code))`)

// asksAgain reports a page that asks for a password or a one-time code, or
// a refusal sent with a 200.
func asksAgain(ex *httpx.Exchange) bool {
	return passwordInput.Match(ex.Body) || codeInput.Match(ex.Body)
}

// formPart is a form's action, or an input's name.
var formPart = regexp.MustCompile(`(?i)<form[^>]*?\saction\s*=\s*["']?([^"'\s>]*)|<input[^>]*?\sname\s*=\s*["']?([^"'\s>]*)`)

// formsOf is the forms on a page, by their addresses and inputs' names: two
// pages that ask for a password, one to sign in and one to change a
// setting, differ in it even where a site gives every page one title.
func formsOf(ex *httpx.Exchange) string {
	var parts []string
	for _, m := range formPart.FindAllSubmatch(ex.Body, -1) {
		action, _, _ := strings.Cut(string(m[1]), "?")
		parts = append(parts, action+" "+string(m[2]))
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), "\n")
}

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// sameKind reports whether two answers with status 200 are the same page
// for two sessions: the same title, or JSON with the same names in it. A
// site may answer every address with its code prompt, and a 200.
func sameKind(a, b *httpx.Exchange) bool {
	if a.Response.StatusCode != b.Response.StatusCode || len(b.Body) == 0 {
		return false
	}
	var ja, jb any
	ea, eb := json.Unmarshal(a.Body, &ja), json.Unmarshal(b.Body, &jb)
	if (ea == nil) != (eb == nil) {
		return false
	}
	if ea == nil {
		return jsonNames(ja) == jsonNames(jb)
	}
	ta, tb := titleTag.FindSubmatch(a.Body), titleTag.FindSubmatch(b.Body)
	if (ta == nil) != (tb == nil) {
		return false
	}
	if ta != nil && !bytes.Equal(bytes.TrimSpace(ta[1]), bytes.TrimSpace(tb[1])) {
		return false
	}
	// Much shorter is a notice in the site's frame, not the page.
	return len(b.Body)*2 > len(a.Body)
}

// jsonNames is what a JSON document is made of: an object's names, or its
// first element's.
func jsonNames(v any) string {
	switch x := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(x))
		for k := range x {
			names = append(names, k)
		}
		slices.Sort(names)
		return "{" + strings.Join(names, ",") + "}"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		return "[" + jsonNames(x[0]) + "]"
	case string:
		return "string"
	case nil:
		return "null"
	}
	return "value"
}

// reached returns the first of pages that s is served as the signed-in
// session was, or nil.
func reached(ctx context.Context, env *engine.Env, pages []privatePage, s *httpx.Session) *httpx.Exchange {
	for _, p := range pages {
		ex, err := env.HTTP.Get(httpx.WithSession(ctx, s), p.url)
		if err == nil && ex.Response.StatusCode == http.StatusOK && !codeInput.Match(ex.Body) &&
			(!passwordInput.Match(ex.Body) || formsOf(ex) == formsOf(p.full)) && sameKind(p.full, ex) {
			return ex
		}
	}
	return nil
}
