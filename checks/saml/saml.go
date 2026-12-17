// Package saml tests how a SAML service provider checks the responses it
// signs users in with.
package saml

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/saml"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	ruleNotVerified = "auth.saml.signature-not-verified"
	ruleUntrusted   = "auth.saml.untrusted-key"
	ruleWrapping    = "auth.saml.signature-wrapping"
	ruleComment     = "auth.saml.comment-truncation"
	ruleReplay      = "auth.saml.replay"
	maxHops         = 6
)

// Check signs in through the identity provider with the scan's account,
// holds the SAML response the browser posts to the service provider, and
// sends forgeries of it, each from a sign-in of its own: the signature
// removed and the NameID changed to an identity no one has; the assertion
// re-signed with a key yawast makes up (its certificate in KeyInfo); a
// forged assertion wrapped around and beside the signed one; a comment in
// the signed NameID; and the same response twice. A forgery that signs in
// as the identity it claims, or as the NameID cut at the comment, is
// reported.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.saml",
		Name: "SAML sign-in",
		Description: "Signs in through the identity provider with the scan's account, holds the SAML response the browser " +
			"posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with " +
			"a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed " +
			"NameID, and the same response twice. Needs an account that signs in through the identity provider.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth", "saml", "browser"},
		Rules:         []string{ruleNotVerified, ruleUntrusted, ruleWrapping, ruleComment, ruleReplay},
	}
}

type tester struct {
	env    *engine.Env
	acct   *auth.Account
	tab    *browser.Tab
	acs    string
	home   string
	nameID string
	shows  bool // the service provider's page shows the NameID once signed in
	anon   *inject.Comparer
	anonEx *httpx.Exchange
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil || acct.Form == nil || acct.Form.URL == "" {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	t := &tester{env: env, acct: acct, tab: tab}
	h, form, xml, err := t.fresh(ctx)
	if errors.Is(err, saml.ErrEncrypted) {
		env.Note("SAML sign-in not tested: the identity provider encrypts its assertions, which yawast can't read or forge")
		return nil
	}
	if err != nil {
		return nil // no SAML response: not a SAML sign-in
	}
	t.acs, t.nameID = h.URL, saml.NameID(xml)
	if !t.setUp(ctx, h, form) {
		return nil
	}
	forged := saml.Forged(t.nameID)
	// When the signature isn't checked, any forgery passes: the others say
	// nothing more.
	stripped := t.try(ctx, ruleNotVerified, "the signature removed, the NameID changed", forged, func(x []byte) ([]byte, error) {
		return saml.SetNameID(saml.StripSignatures(x), forged), nil
	})
	if !stripped {
		t.try(ctx, ruleUntrusted, "re-signed with a key of yawast's own, its certificate in KeyInfo", forged, func(x []byte) ([]byte, error) {
			return saml.SelfSigned(x, forged)
		})
		for _, how := range []string{"forged assertion before the signed one", "the signed assertion inside the forged one",
			"forged assertion after the signed one"} {
			if t.try(ctx, ruleWrapping, how, forged, func(x []byte) ([]byte, error) { return saml.Wrapped(x, forged)[how], nil }) {
				break
			}
		}
	}
	t.comment(ctx)
	t.replay(ctx)
	return nil
}

// fresh signs in at the identity provider (the first time; its session
// serves later) and holds the response the browser posts back.
func (t *tester) fresh(ctx context.Context) (*browser.Held, url.Values, []byte, error) {
	h, err := t.tab.HoldSubmit(ctx, func() error {
		_ = t.tab.Navigate(ctx, t.acct.Form.URL)
		if lf, err := t.tab.FindLogin(); err == nil && lf.Found && lf.Password {
			if _, err := t.tab.SubmitLogin(ctx, t.acct.User(), t.acct.Password()); err != nil {
				return err
			}
		}
		return nil
	}, func(o browser.Outbound) bool {
		return o.Method == http.MethodPost && bytes.Contains(o.Body, []byte("SAMLResponse="))
	}, 30*time.Second)
	if err != nil {
		return nil, nil, nil, err
	}
	form, err := url.ParseQuery(string(h.Body))
	if err != nil {
		return nil, nil, nil, err
	}
	xml, err := saml.Decode(form.Get("SAMLResponse"))
	if err != nil {
		return nil, nil, nil, err
	}
	return h, form, xml, nil
}

// post sends a response to the assertion consumer service with the
// browser's cookies, follows the redirects on its host, and returns the
// page it lands on and the ACS's own answer.
func (t *tester) post(ctx context.Context, h *browser.Held, form url.Values) (landing, first *httpx.Exchange) {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, h.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	jar := parseCookies(h.Cookie)
	if c := joinCookies(jar); c != "" {
		req.Header.Set("Cookie", c)
	}
	first, err = t.env.HTTP.Do(req)
	if err != nil {
		return nil, nil
	}
	ex, cur := first, req.URL
	for range maxHops {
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
		if err != nil || !strings.EqualFold(next.Host, cur.Host) {
			break
		}
		r, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, next.String(), nil)
		if err != nil {
			break
		}
		r.Header.Set("Cookie", joinCookies(jar))
		e, err := t.env.HTTP.Do(r)
		if err != nil {
			break
		}
		ex, cur = e, next
	}
	return ex, first
}

var passwordField = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

// setUp learns the service provider's page signed out, and checks the
// genuine response signs in (and whether the page shows the NameID).
func (t *tester) setUp(ctx context.Context, h *browser.Held, form url.Values) bool {
	landing, _ := t.post(ctx, h, form)
	if landing == nil || landing.Response.StatusCode >= 400 {
		t.env.Note("SAML sign-in not tested: the service provider refused its own identity provider's response")
		return false
	}
	t.home = landing.Request.URL.String()
	a, err1 := t.anonGet(ctx)
	b, err2 := t.anonGet(ctx)
	if err1 != nil || err2 != nil {
		return false
	}
	t.anon, t.anonEx = inject.NewComparer(a, b), a
	t.shows = t.nameID != "" && bytes.Contains(landing.Body, []byte(t.nameID))
	if !t.shows && t.anon.Same(landing, t.anonEx) {
		t.env.Note("SAML sign-in not tested: signed in or not looks the same at " + t.home)
		return false
	}
	return true
}

func (t *tester) anonGet(ctx context.Context) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, t.home, nil)
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

// signedInAs reports whether a landing page is signed in as who: it shows
// who, or (where the page shows no NameID) it's signed in at all.
func (t *tester) signedInAs(landing *httpx.Exchange, who string) (bool, finding.Confidence) {
	if landing == nil || landing.Response.StatusCode >= 400 || passwordField.Match(landing.Body) {
		return false, finding.ConfidenceTentative
	}
	if who != "" && bytes.Contains(landing.Body, []byte(who)) {
		return true, finding.ConfidenceCertain
	}
	if !t.shows && !t.anon.Same(landing, t.anonEx) {
		return true, finding.ConfidenceFirm
	}
	return false, finding.ConfidenceTentative
}

// try sends a forgery of a fresh response, and reports it if it signs in
// as forged.
func (t *tester) try(ctx context.Context, rule, how, forged string, forge func([]byte) ([]byte, error)) bool {
	h, form, xml, err := t.fresh(ctx)
	if err != nil {
		return false
	}
	out, err := forge(xml)
	if err != nil || out == nil {
		return false
	}
	form.Set("SAMLResponse", saml.Encode(out))
	landing, first := t.post(ctx, h, form)
	ok, conf := t.signedInAs(landing, forged)
	if !ok {
		return false
	}
	t.emit(rule, how, conf, first, landing, map[string]string{"forged_name_id": forged, "name_id": t.nameID})
	return true
}

// comment puts a comment in the signed NameID (the signature holds), and
// reports a sign-in as the NameID cut at the comment.
func (t *tester) comment(ctx context.Context) {
	if !t.shows {
		return // without the NameID on the page, who it signed in as can't be told
	}
	h, form, xml, err := t.fresh(ctx)
	if err != nil {
		return
	}
	out, cut, ok := saml.CommentInNameID(xml)
	if !ok {
		return
	}
	form.Set("SAMLResponse", saml.Encode(out))
	landing, first := t.post(ctx, h, form)
	if landing == nil || landing.Response.StatusCode >= 400 || bytes.Contains(landing.Body, []byte(t.nameID)) ||
		!bytes.Contains(landing.Body, []byte(cut)) || t.anon.Same(landing, t.anonEx) {
		return
	}
	t.emit(ruleComment, "a comment in the signed NameID", finding.ConfidenceFirm, first, landing,
		map[string]string{"name_id": t.nameID, "read_as": cut})
}

// replay sends one fresh response twice, each with the cookies the browser
// had, and reports the second signing in too.
func (t *tester) replay(ctx context.Context) {
	h, form, _, err := t.fresh(ctx)
	if err != nil {
		return
	}
	if l, _ := t.post(ctx, h, form); l == nil {
		return
	} else if ok, _ := t.signedInAs(l, t.nameID); !ok {
		return
	}
	landing, first := t.post(ctx, h, form)
	ok, conf := t.signedInAs(landing, t.nameID)
	if !ok {
		return
	}
	t.emit(ruleReplay, "the same response twice", conf, first, landing, map[string]string{"name_id": t.nameID})
}

func (t *tester) emit(rule, how string, conf finding.Confidence, first, landing *httpx.Exchange, data map[string]string) {
	ev := finding.Evidence{}
	if first != nil {
		ev = first.Evidence()
	}
	data["how"] = how
	if landing != nil {
		data["landed_on"] = landing.Request.URL.String()
	}
	ev.Data = data
	t.env.Emit(finding.Finding{RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: t.acs, Method: http.MethodPost, Parameter: "SAMLResponse", ParameterIn: "body"}, Evidence: ev})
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
