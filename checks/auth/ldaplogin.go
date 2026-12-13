package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/checks/inject/ldapi"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(LDAPLogin{}) }

// LDAPLogin signs in with the configured account's name changed into LDAP
// filter syntax. Most applications that sign users in against a directory
// search for the name, then bind as the entry found with the password: an
// unescaped name gives nothing away from outside (every failure looks the
// same), but with the account's own password, "alic*" signs in as alice.
// So it signs in, each time in a fresh browser session, as:
//
//   - the name without its last letter (before any "@"): must fail;
//   - the name with that letter replaced by "*": must succeed, twice;
//   - the name with its first letter as an RFC 4515 escape (\61lice): which
//     only an LDAP filter reads as the name (certain; firm without).
//
// Success is judged as auth.sessions judges it: a page whose response
// shows whether a request is signed in. Validated on Thunderdome 1.16.2
// (CVE-2021-41232) and 1.16.3 in test/labs/ldap.
type LDAPLogin struct{}

func (LDAPLogin) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.ldap-login",
		Name: "LDAP injection in sign-in",
		Description: "Signs in with the configured account's name partly replaced by an LDAP wildcard and escape: " +
			"a directory search built from the name unescaped finds the account anyway. Needs --login-user.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "browser", "injection", "ldap"},
		Rules:         []string{ldapi.Rule},
	}
}

// ldapNames are the names to sign in with: the control (a letter short),
// the wildcard, and the escape. ok is false for names too short, or with
// characters LDAP gives a meaning.
func ldapNames(user string) (control, wildcard, escaped string, ok bool) {
	local, domain, _ := strings.Cut(user, "@")
	if domain != "" {
		domain = "@" + domain
	}
	if len(local) < 3 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`).MatchString(local) {
		return "", "", "", false
	}
	return local[:len(local)-1] + domain, local[:len(local)-1] + "*" + domain,
		fmt.Sprintf(`\%02x`, local[0]) + local[1:] + domain, true
}

func (LDAPLogin) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil || acct.Form == nil {
		return nil // a username and password to vary
	}
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil // signing in failed; auth.login says why
	}
	control, wildcard, escaped, ok := ldapNames(acct.User())
	if !ok {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	// signIn signs in as user in a fresh session: the session, or nil.
	signIn := func(user string) *signedIn {
		tab, err := pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return nil
		}
		defer tab.Close()
		in, problem := signInWith(ctx, env, tab, acct, user, acct.Password(), false)
		if problem != "" {
			return nil
		}
		return in
	}
	in := signIn(acct.User())
	if in == nil {
		return nil
	}
	o := findOracle(ctx, env, in)
	if o == nil {
		return nil // auth.sessions notes it
	}
	// signedInAs reports whether user signs in, and the oracle's page as
	// that session sees it.
	signedInAs := func(user string) (*httpx.Exchange, bool) {
		s := signIn(user)
		if s == nil {
			return nil, false
		}
		ex, err := o.get(ctx, env, s.session)
		return ex, err == nil && o.isSignedIn(ex)
	}
	if _, in := signedInAs(control); in {
		return nil // the name isn't checked exactly (a prefix, or ignored): nothing to tell
	}
	ex, in1 := signedInAs(wildcard)
	if !in1 {
		return nil
	}
	if _, again := signedInAs(wildcard); !again {
		return nil
	}
	_, esc := signedInAs(escaped)
	how := "the sign-in form"
	if !esc && in.request != nil {
		// A browser may refuse the escape (an email input won't take "\"):
		// the sign-in request, sent again with it.
		if s := replaySignIn(ctx, env, in.request, acct.User(), escaped); s != nil {
			if ex, err := o.get(ctx, env, s); err == nil && o.isSignedIn(ex) {
				esc, how = true, "the sign-in request, sent again (the form refuses it)"
			}
		}
	}
	conf := finding.ConfidenceFirm
	shown := fmt.Sprintf("signed in as %q with %s's password (twice), and not as %q", wildcard, acct.User(), control)
	if esc {
		conf = finding.ConfidenceCertain
		shown += fmt.Sprintf(", and as %q through %s (an RFC 4515 escape, which only an LDAP filter reads as the name)", escaped, how)
	}
	ev := ex.Evidence()
	ev.Payload = wildcard
	ev.Data = map[string]string{
		"technique": "sign-in with a wildcard", "user": acct.User(), "wildcard_payload": wildcard, "control": control,
		"escape_payload": escaped, "escape_signed_in": boolString(esc), "checked_at": o.url, "shown": shown,
	}
	env.Emit(finding.Finding{RuleID: ldapi.Rule, Confidence: conf,
		Location: finding.Location{URL: in.page.String(), Method: "POST", Parameter: "username"}, Evidence: ev})
	return nil
}

// replaySignIn sends the browser's sign-in request again, with the
// username (as the request encoded it) replaced, in a fresh session: the
// session its response set, or nil.
func replaySignIn(ctx context.Context, env *engine.Env, r *browser.Request, user, as string) *httpx.Session {
	body := r.Body
	jsonOf := func(s string) string { b, _ := json.Marshal(s); return strings.Trim(string(b), `"`) }
	switch {
	case strings.Contains(body, `"`+jsonOf(user)+`"`):
		body = strings.Replace(body, `"`+jsonOf(user)+`"`, `"`+jsonOf(as)+`"`, 1)
	case strings.Contains(body, "="+url.QueryEscape(user)):
		body = strings.Replace(body, "="+url.QueryEscape(user), "="+url.QueryEscape(as), 1)
	default:
		return nil
	}
	req, err := http.NewRequestWithContext(httpx.WithSession(ctx, nil), r.Method, r.URL, strings.NewReader(body))
	if err != nil {
		return nil
	}
	for k, v := range r.Headers {
		switch strings.ToLower(k) {
		case "cookie", "content-length", "host":
		default:
			req.Header.Set(k, v)
		}
	}
	if r.ContentType != "" {
		req.Header.Set("Content-Type", r.ContentType)
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode >= 400 {
		return nil
	}
	var cookies []string
	for _, c := range ex.Response.Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	if len(cookies) == 0 {
		return nil
	}
	return &httpx.Session{Cookie: strings.Join(cookies, "; "), Secrets: cookies}
}
