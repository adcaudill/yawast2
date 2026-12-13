package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/totp"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(TOTPChecks{}) }

const (
	rule2FABypass        = "auth.totp.bypass" //nolint:gosec // a rule ID, not a credential
	rule2FAReuse         = "auth.totp.code-reuse"
	rule2FAWindow        = "auth.totp.window"
	rule2FANoLockout     = "auth.totp.no-lockout"
	rule2FAWeakSecret    = "auth.totp.weak-secret"   //nolint:gosec // a rule ID, not a credential
	rule2FASecretLeak    = "auth.totp.secret-leaked" //nolint:gosec // a rule ID, not a credential
	rule2FARecovery      = "auth.totp.recovery-reuse"
	rule2FADisable       = "auth.totp.disable-without-reauth"
	rule2FASecretShown   = "auth.totp.secret-shown-again" //nolint:gosec // a rule ID, not a credential
	totpWindowOffsetStep = 4                              // two minutes, at 30s steps
)

// maxWrongCodes is how many wrong codes the lockout test enters (fewer in
// tests).
var maxWrongCodes = 30

// TOTPChecks tests the second factor of an account the scan registered and
// set up an authenticator app on (register.totp), signing in again and
// again in sessions of its own:
//
//   - signed in with the password, the session reaches signed-in pages
//     before the code is entered (bypass);
//   - a code that signed in once signs in again (RFC 6238 section 5.2);
//   - codes two and five minutes old, or ahead, sign in (a wide window);
//   - after thirty wrong codes, the right one still signs in (no lockout
//     or slowing down: six digits can be guessed);
//   - the secret is under 128 bits (RFC 4226), was sent to another site
//     when it was set up (a QR code drawn by a web service), or is shown
//     again on the settings page afterwards;
//   - a recovery code signs in twice;
//   - the app can be removed without the password or a code.
//
// It runs last, and only on an account the scan made: thirty wrong codes
// may lock it, and the last test turns its second factor off.
type TOTPChecks struct{}

func (TOTPChecks) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.totp",
		Name: "Two-factor authentication (TOTP)",
		Description: "Signs in again and again with an account the scan registered and set up an authenticator app on " +
			"(register.totp): before the code, with a used, old, or wrong code, with a recovery code twice; and checks " +
			"the secret and turning the app off. Needs register: {totp: true}.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth", "browser", "2fa"},
		Rules: []string{rule2FABypass, rule2FAReuse, rule2FAWindow, rule2FANoLockout, rule2FAWeakSecret, rule2FASecretLeak,
			rule2FARecovery, rule2FADisable, rule2FASecretShown},
	}
}

func (TOTPChecks) Run(ctx context.Context, env *engine.Env) error {
	acct := totpAccount(env.Settings.Auth)
	if acct == nil {
		if r := env.Settings.Auth; r != nil && r.Register != nil && r.Register.TOTP {
			env.Note("two-factor authentication not tested: no registered account has an authenticator app (see the notes on registering)")
		}
		return nil
	}
	key, ok := acct.TOTPKey()
	if !ok {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	t := &totpTester{env: env, pool: pool, acct: acct, key: key}
	env.Note("two-factor authentication tested with " + acct.Name)
	t.checkSecret()
	full, problem := t.signIn(ctx, nil)
	if problem != "" {
		env.Note("two-factor authentication not tested: signing in with the code failed (" + problem + ")")
		return nil
	}
	o := t.crossSessionOracle(ctx, full)
	t.o = o
	t.testBypass(ctx, o)
	t.testReuse(ctx)
	t.testWindow(ctx)
	t.testRecovery(ctx)
	if !t.testLockout(ctx) {
		t.testDisable(ctx)
	}
	return nil
}

// totpAccount picks the account to test: a registered one with an
// authenticator app, not the scan's own when there's another, nor the one
// the password reset check uses (the last registered).
func totpAccount(cfg *auth.Config) *auth.Account {
	if cfg == nil {
		return nil
	}
	var cands []*auth.Account
	for _, a := range cfg.Accounts {
		if a.Registered && a.Form != nil && a.Form.TOTP != nil {
			cands = append(cands, a)
		}
	}
	reset := resetAccount(cfg)
	if len(cands) > 1 {
		for i := len(cands) - 1; i >= 0; i-- {
			if cands[i] != reset && cands[i] != cfg.Primary() {
				return cands[i]
			}
		}
		for _, c := range cands {
			if c != reset {
				return c
			}
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return nil
}

type totpTester struct {
	env  *engine.Env
	pool *browser.Pool
	acct *auth.Account
	key  totp.Key
	o    *oracle // the page that tells signed in from not
}

// signIn signs in apart with the code code gives (nil: the current one).
// A sign-in with a chosen code that looks done is checked on the page that
// tells signed in from not: a site may leave the browser on a page with
// nothing to fill in that isn't signed in (Joomla's choice of methods,
// after a wrong code).
func (t *totpTester) signIn(ctx context.Context, code func(context.Context) (string, error)) (*signedIn, string) {
	if code != nil {
		ctx = withCode(ctx, code)
	}
	in, problem := signInAccount(ctx, t.env, t.acct, signInApart)
	if problem == "" && code != nil && t.o != nil {
		if ex, err := t.o.get(ctx, t.env, in.session); err != nil || !t.o.isSignedIn(ex) {
			return nil, "signing in ended on " + in.landing + ", which isn't signed in: " + codeRefused
		}
	}
	return in, problem
}

func (t *totpTester) location() finding.Location {
	return finding.Location{URL: t.acct.LoginURL(), Method: "POST"}
}

func (t *totpTester) emit(rule, key string, data map[string]string) {
	data["account"] = t.acct.Name
	t.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: t.location(), Key: key,
		Evidence: finding.Evidence{Data: data}})
}

// checkSecret reports a short secret, and one sent to another site or
// shown again (from enrollment).
func (t *totpTester) checkSecret() {
	if bits := len(t.key.Secret) * 8; bits < 128 {
		t.emit(rule2FAWeakSecret, "", map[string]string{"bits": strconv.Itoa(bits),
			"how": "the authenticator's secret is " + strconv.Itoa(bits) + " bits; RFC 4226 asks for at least 128"})
	}
	if e := t.acct.TOTPEnrollment; e != nil {
		for _, host := range e.SentTo {
			t.emit(rule2FASecretLeak, host, map[string]string{"to": host,
				"how": "setting up the authenticator app, the page sent its secret to " + host + " (a QR code drawn by a web service)"})
		}
		if e.ShownAgain != "" {
			t.emit(rule2FASecretShown, "", map[string]string{"page": e.ShownAgain,
				"how": "the authenticator's secret is shown again on " + e.ShownAgain + " after it was set up"})
		}
	}
}

// halfSignIn signs in with the password only, stopping at the code prompt:
// the browser's session then, or nil.
func (t *totpTester) halfSignIn(ctx context.Context) *httpx.Session {
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	var half *httpx.Session
	stop := errors.New("stopped at the code prompt")
	_, _ = signInWith(withCode(ctx, func(context.Context) (string, error) {
		if c, _, err := tab.Cookies(t.env.Target); err == nil && c != "" {
			half = &httpx.Session{Cookie: c, Secrets: cookieValues(c)}
		}
		return "", stop
	}), t.env, tab, t.acct, t.acct.User(), t.acct.Password(), false)
	return half
}

func cookieValues(header string) []string {
	var out []string
	for _, p := range strings.Split(header, ";") {
		if _, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && len(v) >= 8 {
			out = append(out, v)
		}
	}
	return out
}

// testBypass: the session after the password, before the code, on the page
// that tells signed in from not.
func (t *totpTester) testBypass(ctx context.Context, o *oracle) {
	if o == nil {
		t.env.Note("two-factor bypass not tested: no page tells signed in from not (set the account's check url)")
		return
	}
	half := t.halfSignIn(ctx)
	if half == nil {
		return
	}
	ex, err := o.get(ctx, t.env, half)
	if err != nil || !o.isSignedIn(ex) {
		return
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"account": t.acct.Name, "checked_at": o.url,
		"how": "signed in with the password, the session reached a signed-in page without the code"}
	t.env.Emit(finding.Finding{RuleID: rule2FABypass, Confidence: finding.ConfidenceCertain, Location: t.location(), Evidence: ev})
}

// waitFreshStep waits for a time step no sign-in has used a code from, with
// at least need left of it.
func (t *totpTester) waitFreshStep(ctx context.Context, need time.Duration) (int64, error) {
	for {
		now := time.Now()
		step := t.key.Step(now)
		usedMu.Lock()
		used := usedSteps[keyID(t.key)] >= step
		usedMu.Unlock()
		if !used && t.key.StepEnds(step).Sub(now) >= need {
			return step, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(time.Until(t.key.StepEnds(step)) + 200*time.Millisecond):
		}
	}
}

// markUsed records that step's code was entered, so ordinary sign-ins wait
// for the next.
func (t *totpTester) markUsed(step int64) {
	id := keyID(t.key)
	usedMu.Lock()
	if usedSteps[id] < step {
		usedSteps[id] = step
	}
	usedMu.Unlock()
}

// testReuse signs in with a code, then again with the same code at once.
func (t *totpTester) testReuse(ctx context.Context) {
	step, err := t.waitFreshStep(ctx, 22*time.Second)
	if err != nil {
		return
	}
	code := t.key.Code(step)
	t.markUsed(step)
	fixed := func(context.Context) (string, error) { return code, nil }
	if _, problem := t.signIn(ctx, fixed); problem != "" {
		t.env.Log.Debug("totp: the first sign-in with a code failed", "problem", problem)
		return
	}
	if _, problem := t.signIn(ctx, fixed); problem == "" {
		t.emit(rule2FAReuse, "", map[string]string{"how": "the same code signed in twice, within its 30 seconds"})
	}
}

// testWindow signs in with codes well before and after now.
func (t *totpTester) testWindow(ctx context.Context) {
	var accepted []string
	for _, off := range []int{-10, -totpWindowOffsetStep, totpWindowOffsetStep, 10} {
		if ctx.Err() != nil {
			return
		}
		o := off
		_, problem := t.signIn(ctx, func(context.Context) (string, error) {
			return t.key.Code(t.key.Step(time.Now()) + int64(o)), nil
		})
		if problem == "" {
			secs := o * int(t.key.Period/time.Second)
			if secs < 0 {
				accepted = append(accepted, strconv.Itoa(-secs)+"s old")
			} else {
				accepted = append(accepted, strconv.Itoa(secs)+"s ahead")
			}
		}
	}
	if len(accepted) > 0 {
		t.emit(rule2FAWindow, "", map[string]string{"accepted": strings.Join(accepted, ", "),
			"how": "codes for times well away from now signed in: " + strings.Join(accepted, ", ")})
	}
}

// testRecovery signs in with a recovery code, then with it again.
func (t *totpTester) testRecovery(ctx context.Context) {
	if len(t.acct.Recovery) == 0 {
		return
	}
	code := t.acct.Recovery[len(t.acct.Recovery)-1]
	fixed := func(context.Context) (string, error) { return code, nil }
	rctx := context.WithValue(ctx, recoveryKey{}, true)
	if _, problem := t.signIn(rctx, fixed); problem != "" {
		t.env.Log.Debug("totp: a recovery code didn't sign in", "problem", problem)
		return
	}
	t.acct.Recovery = t.acct.Recovery[:len(t.acct.Recovery)-1]
	if _, problem := t.signIn(rctx, fixed); problem == "" {
		t.emit(rule2FARecovery, "", map[string]string{"how": "a recovery code signed in twice"})
	}
}

// testLockout enters maxWrongCodes wrong codes, then the right one; it
// reports whether the account is locked out after.
func (t *totpTester) testLockout(ctx context.Context) bool {
	wrong := func(context.Context) (string, error) {
		step := t.key.Step(time.Now())
		near := []string{t.key.Code(step - 1), t.key.Code(step), t.key.Code(step + 1)}
		for {
			n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
			c := fmt.Sprintf("%0*d", t.key.Digits, n.Int64())
			if t.key.Digits == 8 {
				m, _ := rand.Int(rand.Reader, big.NewInt(100000000))
				c = fmt.Sprintf("%08d", m.Int64())
			}
			if !slices.Contains(near, c) {
				return c, nil
			}
		}
	}
	refused := 0
	for range maxWrongCodes {
		if ctx.Err() != nil {
			return false
		}
		_, problem := t.signIn(ctx, wrong)
		if problem == "" {
			return false // a wrong code signed in: something else is wrong; not this test's to say
		}
		if !strings.Contains(problem, codeRefused) {
			break // no code prompt any more: locked, or slowed down
		}
		refused++
	}
	// The right code, once (a refusal now is the answer).
	_, problem := t.signIn(ctx, func(ctx context.Context) (string, error) { return currentCode(ctx, t.key) })
	if problem == "" && refused == maxWrongCodes {
		t.emit(rule2FANoLockout, "", map[string]string{"wrong_codes": strconv.Itoa(refused),
			"how": strconv.Itoa(refused) + " wrong codes in a row, then the right one signed in"})
		return false
	}
	if problem != "" {
		t.env.Note("after " + strconv.Itoa(refused) + " wrong codes, " + t.acct.Name + " no longer signs in (" + problem +
			"): the site limits them; turning the app off not tested")
		return true
	}
	return false
}

// testDisable turns the app off from its settings page and reports it if
// that took neither the password nor a code. The account signs in with
// its password alone afterwards.
func (t *totpTester) testDisable(ctx context.Context) {
	e := t.acct.TOTPEnrollment
	if e == nil || e.Page == "" {
		return
	}
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	if _, problem := signInTab(ctx, t.env, tab, t.acct); problem != "" {
		return
	}
	if err := tab.Navigate(ctx, e.Page); err != nil {
		return
	}
	asked, pressed := tab.DisableTOTP(ctx)
	if !pressed {
		ctrls, _ := browser.Evaluate[string](tab, `Array.from(document.querySelectorAll('button, a, input[type=submit], [role=button], [role=menuitem]')).map(e => (e.tagName + ':' + (e.textContent || e.value || '').trim().replace(/\s+/g, ' ').slice(0, 40) + '|' + (e.getAttribute('aria-label') || e.title || '') + '|' + (e.getAttribute('href') || (e.form && e.form.getAttribute('action')) || '') + '|' + (e.offsetWidth > 0))).join(' ;; ')`)
		t.env.Log.Debug("totp: no control to turn the app off on its page", "page", e.Page, "controls", truncate(ctrls, 2500))
		return
	}
	if asked {
		return // it asked for the password or a code: as it should
	}
	// Turned off? Signing in no longer asks for a code.
	in, problem := signInAccount(ctx, t.env, t.acct, signInApart)
	if problem != "" || in.codeSent {
		return
	}
	t.acct.Form.TOTP = nil
	// Firm, not certain: the session had just signed in, and a site that
	// asks again only for older sessions (a "recent sign-in" rule) passes
	// this way too.
	t.env.Emit(finding.Finding{RuleID: rule2FADisable, Confidence: finding.ConfidenceFirm, Location: t.location(),
		Evidence: finding.Evidence{Data: map[string]string{"account": t.acct.Name, "page": e.Page,
			"how": "the authenticator app was turned off from " + e.Page + " without the password or a code, in a session " +
				"that had just signed in (a site that asks again only for older sessions behaves this way too)"}}})
}

// crossSessionOracle finds the page that tells signed in from not, and
// teaches it what differs between two signed-in sessions (each page has
// its own tokens), so it can judge sessions other than the one it was
// found with; nil if it can't.
func (t *totpTester) crossSessionOracle(ctx context.Context, full *signedIn) *oracle {
	o := findOracle(ctx, t.env, full)
	if o == nil {
		return nil
	}
	other, problem := t.signIn(ctx, nil)
	if problem != "" {
		return nil
	}
	a, err1 := o.get(ctx, t.env, full.session)
	b, err2 := o.get(ctx, t.env, other.session)
	if err1 != nil || err2 != nil {
		return nil
	}
	if o.in == nil {
		o.cmp.Learn(a, b)
	}
	if c, err := o.get(ctx, t.env, other.session); err == nil && o.isSignedIn(c) {
		return o
	}
	// Too different in each session to compare: by status, if the page
	// refuses a visitor without a session and answers both sessions 200.
	n, err := o.get(ctx, t.env, nil)
	if err == nil && a.Response.StatusCode == http.StatusOK && b.Response.StatusCode == http.StatusOK &&
		(n.Response.StatusCode == http.StatusUnauthorized || n.Response.StatusCode == http.StatusForbidden ||
			(n.Response.StatusCode >= 300 && n.Response.StatusCode < 400) ||
			(n.Response.StatusCode == http.StatusOK && passwordInput.Match(n.Body))) {
		o.byStatus = true
		if o.isSignedIn(a) && o.isSignedIn(b) && !o.isSignedIn(n) {
			t.env.Note("two-factor tests judge signed in by " + o.url + "'s status: it differs in each session")
			return o
		}
	}
	t.env.Note("two-factor tests judge sign-ins by the browser alone: " + o.url + " looks different in each session")
	return nil
}
