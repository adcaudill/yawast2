package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleOtherAccount     = "auth.mfa.other-account"
	ruleChangeBeforeCode = "auth.mfa.change-before-code"
	ruleSetupNoReauth    = "auth.mfa.setup-no-reauth"
	ruleSetupUnverified  = "auth.totp.setup-unverified"
	ruleMFASessionsKept  = "auth.mfa.sessions-kept"
)

// testSecond registers one more account, sets up an app on it, and tests
// what takes two accounts, or an account from its start:
//
//   - a wrong code turns the second factor on (whoever mistyped the secret
//     is locked out);
//   - a session from before the second factor was turned on stays signed in;
//   - the first account's code signs the second in, or the code step
//     signs in the account its request names, not the one whose code it is;
//   - the first account's remembered device signs the second in;
//   - with the password alone, at the code prompt, the app can be turned
//     off, or another set up.
func (t *totpTester) testSecond(ctx context.Context) {
	env, cfg, in := t.env, t.env.Settings.Auth, t.env.Settings.Inbox
	if cfg == nil || cfg.Register == nil || in == nil || t.o == nil || ctx.Err() != nil {
		return
	}
	acct, problem := registerOne(ctx, env, t.pool, in, cfg.Register, cfg.Register.Accounts()+3)
	if problem != "" {
		env.Note("two-factor tests with a second account not done: registering it failed (" + problem + ")")
		return
	}
	acct.Name = "registered-mfa"
	env.Note("registered one more account for the two-factor tests, which remains on the site: " + acct.EmailOf())
	before, problem := signInAccount(ctx, env, acct, signInApart)
	var o *oracle
	if problem == "" {
		o = findOracle(ctx, env, before)
	}
	probe := &enrollProbe{wrongFirst: true, takenWrong: func() bool { return t.asksForCode(ctx, acct) }}
	if problem := enrollTOTP(ctx, env, t.pool, acct, cfg.Register.TOTPURL, probe); problem != "" {
		env.Note("two-factor tests with a second account not done: setting up its authenticator app failed (" + problem + ")")
		return
	}
	page := acct.TOTPEnrollment.Page
	if probe.unverified {
		env.Emit(finding.Finding{RuleID: ruleSetupUnverified, Confidence: finding.ConfidenceCertain, Location: finding.Location{URL: page},
			Evidence: finding.Evidence{Data: map[string]string{"account": acct.Name, "page": page,
				"how": "setting up an authenticator app, a wrong code turned the second factor on: signing in then asked for one"}}})
	}
	if o != nil && !otherSessionsOffer(probe.text) {
		if ex, err := o.get(ctx, env, before.session); err == nil && o.isSignedIn(ex) {
			ev := ex.Evidence()
			ev.Data = map[string]string{"account": acct.Name, "page": page, "checked_at": o.url,
				"how": "after an authenticator app was set up, a session signed in before it, with the password alone, is still signed in, " +
					"and the page offered no way to end it"}
			env.Emit(finding.Finding{RuleID: ruleMFASessionsKept, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: page}, Evidence: ev})
		}
	}
	key, ok := acct.TOTPKey()
	if !ok {
		return
	}
	s := &totpTester{env: env, pool: t.pool, acct: acct, key: key}
	full, problem := s.signIn(ctx, nil)
	if problem != "" {
		env.Note("two-factor tests with a second account not done: signing in with its code failed (" + problem + ")")
		return
	}
	if s.o = s.crossSessionOracle(ctx, full); s.o == nil {
		return
	}
	t.second = s
	t.testOtherCode(ctx)
	t.testSwitchAccount(ctx)
	t.testTrustOther(ctx)
	if s.testChangeBeforeCode(ctx) {
		t.second = nil // its second factor isn't what it was
	}
}

// testOtherCode signs the second account in with the first's code.
func (t *totpTester) testOtherCode(ctx context.Context) {
	step, err := t.waitFreshStep(ctx, 20*time.Second)
	if err != nil {
		return
	}
	code := t.key.Code(step)
	t.markUsed(step)
	if _, problem := t.second.signIn(ctx, func(context.Context) (string, error) { return code, nil }); problem != "" {
		return
	}
	t.emit(ruleOtherAccount, "code", map[string]string{"other_account": t.second.acct.Name,
		"how": "with " + t.second.acct.Name + "'s password, the code from " + t.acct.Name + "'s authenticator app signed in"})
}

// codeParams are the values a held code step sends, by name: in its body
// (a form, or JSON), its URL, and its cookies.
type codeParams struct{ body, query, cookies map[string]string }

func paramsOf(h *browser.Held) codeParams {
	p := codeParams{body: map[string]string{}, query: map[string]string{}, cookies: cookieMap(h.Cookie)}
	pairs := func(s string, into map[string]string) {
		q, _ := url.ParseQuery(s)
		for k := range q {
			into[k] = q.Get(k)
		}
	}
	if u, err := url.Parse(h.URL); err == nil {
		pairs(u.RawQuery, p.query)
	}
	mt, _, _ := mime.ParseMediaType(h.Header.Get("Content-Type"))
	switch {
	case strings.HasSuffix(mt, "json"):
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(h.Body))
		dec.UseNumber()
		if dec.Decode(&doc) == nil {
			for k, v := range doc {
				switch v.(type) {
				case string, json.Number:
					p.body[k] = fmt.Sprint(v)
				}
			}
		}
	case mt == "application/x-www-form-urlencoded":
		pairs(string(h.Body), p.body)
	}
	return p
}

var (
	// accountParam names what says whose sign-in a code step is.
	accountParam = regexp.MustCompile(`(?i)user|uid|account|acct|email|login|member|customer|verify|\bid$|_id$`)
	// notAccountParam names a sign-in's own secrets: swapping those is
	// signing in as the other account, not naming it.
	notAccountParam = regexp.MustCompile(`(?i)sess|sid|csrf|xsrf|token|nonce|state|challenge|flow|key|secret|sig|code|otp`)
)

// swapNamed returns which of a's values name its account and have another
// value in b, by name: the value is one of the account's own names, or its
// name says so.
func swapNamed(a, b map[string]string, names []string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		w, ok := b[k]
		if !ok || v == w || v == "" || w == "" || len(w) > 100 {
			continue
		}
		own := false
		for _, n := range names {
			own = own || (n != "" && strings.EqualFold(n, v))
		}
		if own || (accountParam.MatchString(k) && !notAccountParam.MatchString(k)) {
			out[k] = w
		}
	}
	return out
}

func swapPairs(s string, swap map[string]string) string {
	parts := strings.Split(s, "&")
	for i, p := range parts {
		name, _, _ := strings.Cut(p, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			if w, ok := swap[n]; ok {
				parts[i] = name + "=" + url.QueryEscape(w)
			}
		}
	}
	return strings.Join(parts, "&")
}

func swapCookies(header string, swap map[string]string) string {
	parts := strings.Split(header, ";")
	for i, p := range parts {
		name, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		parts[i] = strings.TrimSpace(p)
		if w, ok := swap[name]; ok {
			parts[i] = name + "=" + w
		}
	}
	return strings.Join(parts, "; ")
}

// testSwitchAccount holds the first account's code step, its code right,
// and sends it naming the second account wherever it names the first: a
// session of the second's after is one its password and code weren't
// needed for.
func (t *totpTester) testSwitchAccount(ctx context.Context) {
	other := t.second.holdCode(ctx, t.second.wrong(), false)
	if other == nil {
		return
	}
	step, err := t.waitFreshStep(ctx, 22*time.Second)
	if err != nil {
		return
	}
	code := t.key.Code(step)
	t.markUsed(step)
	h := t.holdCode(ctx, code, false)
	if h == nil {
		return
	}
	names := []string{t.acct.User(), t.acct.EmailOf(), t.acct.Username}
	pa, pb := paramsOf(h), paramsOf(other)
	body, query, cookies := swapNamed(pa.body, pb.body, names), swapNamed(pa.query, pb.query, names), swapNamed(pa.cookies, pb.cookies, names)
	if len(body)+len(query)+len(cookies) == 0 {
		return // nothing in the request says whose sign-in it is
	}
	sent := h.Body
	if len(body) > 0 {
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(h.Body))
		dec.UseNumber()
		if dec.Decode(&doc) == nil {
			for k, w := range body {
				if _, number := doc[k].(json.Number); number {
					doc[k] = json.Number(w)
				} else {
					doc[k] = w
				}
			}
			sent, _ = json.Marshal(doc)
		} else {
			sent = []byte(swapPairs(string(h.Body), body))
		}
	}
	u, err := url.Parse(h.URL)
	if err != nil {
		return
	}
	u.RawQuery = swapPairs(u.RawQuery, query)
	_, sessions, err := sendHeld(ctx, t.env, h, u.String(), swapCookies(h.Cookie, cookies), sent)
	if err != nil {
		return
	}
	var where []string
	for _, m := range []map[string]string{body, query, cookies} {
		for k := range m {
			where = append(where, k)
		}
	}
	for _, s := range sessions {
		ex := t.signedInAsSecond(ctx, s)
		if ex == nil {
			continue
		}
		ev := ex.Evidence()
		ev.Data = map[string]string{"account": t.acct.Name, "other_account": t.second.acct.Name, "changed": strings.Join(where, ", "),
			"how": "the code step sent with " + t.acct.Name + "'s code, naming " + t.second.acct.Name + " in " + strings.Join(where, ", ") +
				", signed in as " + t.second.acct.Name}
		t.env.Emit(finding.Finding{RuleID: ruleOtherAccount, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: h.URL, Method: h.Method}, Key: "user", Evidence: ev})
		return
	}
}

// signedInAsSecond returns the page that shows s signed in as the second
// account: naming it, and not the first. nil otherwise, or where no page
// names whose session it is.
func (t *totpTester) signedInAsSecond(ctx context.Context, s *httpx.Session) *httpx.Exchange {
	names := func(ex *httpx.Exchange, of *totpTester) bool {
		body := bytes.ToLower(ex.Body)
		for _, n := range []string{of.acct.EmailOf(), of.acct.Username, of.acct.User()} {
			if len(n) >= 5 && bytes.Contains(body, []byte(strings.ToLower(n))) {
				return true
			}
		}
		return false
	}
	for _, u := range []string{t.second.o.url, t.second.acct.TOTPEnrollment.Page} {
		ex, err := t.env.HTTP.Get(httpx.WithSession(ctx, s), u)
		if err == nil && names(ex, t.second) && !names(ex, t) && !asksAgain(ex) {
			return ex
		}
	}
	return nil
}

// testChangeBeforeCode, on t's account (the second), stops at the code
// prompt and goes to the settings page: with the password it has, it turns
// the app off, or sets up another. It reports whether the account's
// second factor changed.
func (t *totpTester) testChangeBeforeCode(ctx context.Context) bool {
	page := t.acct.TOTPEnrollment.Page
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return false
	}
	defer tab.Close()
	if halfSignIn(ctx, t.env, tab, t.acct) == nil || tab.Navigate(ctx, page) != nil {
		return false
	}
	want, err := url.Parse(page)
	if err != nil || currentURL(tab) != want.Path || tab.AsksForCode() {
		return false // sent back to the prompt, or to sign in
	}
	emit := func(key, how string) {
		t.env.Emit(finding.Finding{RuleID: ruleChangeBeforeCode, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: page}, Key: key,
			Evidence: finding.Evidence{Data: map[string]string{"account": t.acct.Name, "page": page, "how": how}}})
	}
	if asked, pressed := tab.DisableTOTP(ctx); pressed {
		if asked {
			tab.AnswerReauth(ctx, t.acct.Password(), "")
		}
		if again, err := t.pool.NewIsolatedTab(ctx, nil); err == nil {
			off := passwordAlone(ctx, t, again, t.acct)
			again.Close()
			if off {
				t.acct.Form.TOTP = nil
				emit("disable", "with the password alone, stopped at the code prompt, the authenticator app was turned off from "+page+
					"; the password then signed in without a code")
				return true
			}
		}
	}
	// Another app set up in place of the account's own.
	if tab.Navigate(ctx, page) != nil {
		return false
	}
	if s, err := tab.FindTOTPSetup(); err != nil || (s.Action == "" && !s.Code) {
		return false
	}
	trial := *t.acct
	form := *t.acct.Form
	form.TOTP = nil
	trial.Form, trial.TOTPEnrollment, trial.Recovery = &form, nil, nil
	if enrollOn(ctx, t.env, tab, &trial, []string{page}, nil) != "" {
		return false
	}
	key, ok := trial.TOTPKey()
	if !ok || bytes.Equal(key.Secret, t.key.Secret) {
		return false
	}
	now := &totpTester{env: t.env, pool: t.pool, acct: &trial, key: key, o: t.o}
	if _, problem := now.signIn(ctx, now.code); problem != "" {
		return false
	}
	emit("enroll", "with the password alone, stopped at the code prompt, a new authenticator app was set up from "+page+
		", and its code then signed in")
	return true
}
