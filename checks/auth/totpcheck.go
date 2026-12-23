package auth

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"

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
	rule2FAWeakRecovery  = ruleWeakCode
	rule2FAResetBypass   = "auth.totp.reset-bypass" //nolint:gosec // a rule ID, not a credential
	totpWindowOffsetStep = 4                        // two minutes, at 30s steps
)

// maxWrongCodes is how many wrong codes the lockout test enters (fewer in
// tests).
var maxWrongCodes = 30

// TOTPChecks tests the second factor of an account the scan registered and
// set up an authenticator app on (register.totp), signing in again and
// again in sessions of its own:
//
//   - any code signs in, or none: a wrong one, the field left out, empty,
//     null, or a list;
//   - the session ID from before the code is the signed-in one after it;
//   - a code that signed in once signs in again (RFC 6238 section 5.2), or,
//     where it doesn't, signs in several sessions sending it at once (as
//     can a recovery code);
//   - codes two and five minutes old, or ahead, sign in (a wide window);
//   - after thirty wrong codes, the right one still signs in (no lockout
//     or slowing down: six digits can be guessed);
//   - the secret is under 128 bits (RFC 4226), was sent to another site
//     when it was set up (a QR code drawn by a web service), or is shown
//     again on the settings page afterwards;
//   - recovery codes under 20 bits (ASVS V6.5.4), or one that signs in
//     twice;
//   - a password reset (with an inbox) that signs the browser in, or turns
//     the second factor off, without the code (ASVS V6.4.3);
//   - old recovery codes still sign in once new ones are made;
//   - the password alone gets in another way: HTTP Basic, an API's sign-in,
//     the OAuth password grant, XML-RPC, an emailed link;
//   - "remember this device" works for another account, or outlives a new
//     password;
//   - a limit on wrong codes lifted by a made-up client address, or beaten
//     by codes sent at once;
//   - the app can be set up, or removed, without the password or a code, or
//     with a wrong one.
//
// With register:, it makes a second account, for what takes two (see
// testSecond).
//
// It runs last, and only on an account the scan made: thirty wrong codes
// may lock it, and the last test turns its second factor off.
type TOTPChecks struct{}

func (TOTPChecks) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.totp",
		Name: "Two-factor authentication (TOTP)",
		Description: "Signs in again and again with an account the scan registered and set up an authenticator app on " +
			"(register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code " +
			"(and one recovery code) in several sessions at once, after a " +
			"password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and " +
			"checks the secret, the recovery codes, \"remember this device\", the limit on wrong codes, and setting up and " +
			"turning off the app. Registers one more account for what takes two. Needs register: {totp: true}.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		// After the reset check, which may reset the same account's
		// password: never both at once.
		After: []string{"auth.password-reset", "auth.mfa-bypass"},
		Tags:  []string{"auth", "browser", "2fa"},
		Rules: []string{rule2FAReuse, rule2FAWindow, rule2FANoLockout, rule2FAWeakSecret, rule2FASecretLeak,
			rule2FARecovery, rule2FADisable, rule2FASecretShown, rule2FAWeakRecovery, rule2FAResetBypass, rule2FACodeRace,
			rule2FARecoveryRace, ruleCodeNotChecked, ruleNotRotated, ruleOldRecovery, ruleOtherWayIn, ruleTrustOther, ruleTrustKept,
			ruleOtherAccount, ruleChangeBeforeCode, ruleSetupNoReauth, ruleSetupUnverified, ruleMFASessionsKept, ruleLimitBypass},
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
	t.o = t.crossSessionOracle(ctx, full)
	t.testRotation(ctx, full)
	if t.testWrongCode(ctx) {
		// Any code signs in: which ones do says nothing.
		if !t.testReset(ctx) {
			t.testDisable(ctx)
		}
		return nil
	}
	t.testReuse(ctx)
	t.testCodeRace(ctx)
	t.testWindow(ctx)
	t.testRecovery(ctx)
	t.testRecoveryRace(ctx)
	t.testOldRecovery(ctx)
	t.testWaysIn(ctx, full)
	t.testCodeStep(ctx)
	t.testSecond(ctx)
	password := t.acct.Password()
	if t.testReset(ctx) {
		return nil // the second factor is off: what's left tests it
	}
	if t.acct.Password() != password {
		t.testTrustKept(ctx)
	}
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
	// reused and recoveryReused say a code, or a recovery code, signed in
	// twice one after the other: racing them then shows nothing more.
	reused, recoveryReused bool
	// digits is how long a code is, for an account whose codes are emailed
	// (it has no key).
	digits int
	// trust are the cookies "remember this device" set, once they're seen
	// to stand in for the code.
	trust []*network.CookieParam
	// second is another account with an app, made for these tests.
	second *totpTester
	// refused counts the codes refused since the last sign-in that worked:
	// see room.
	refused int
}

// maxRefused is how many refused codes in a row the tests leave an account
// with, before the one that means to lock it: many sites stop at five.
const maxRefused = 4

// room signs in, which clears a site's count of wrong codes, when n more
// would take the account past maxRefused: locked, or slowed down, it would
// look sound to every test after.
func (t *totpTester) room(ctx context.Context, n int) {
	if t.refused > 0 && t.refused+n > maxRefused {
		_, _ = t.signIn(ctx, nil)
	}
}

// code is the app's current code, one no sign-in has used.
func (t *totpTester) code(ctx context.Context) (string, error) { return currentCode(ctx, t.key) }

// wrong is a code that isn't right now, nor near now.
func (t *totpTester) wrong() string {
	if len(t.key.Secret) == 0 {
		return randomDigits(t.digits)
	}
	return wrongCodeFor(t.key)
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
	if problem != "" {
		t.refused++
		return in, problem
	}
	if code != nil && t.o != nil {
		if ex, err := t.o.get(ctx, t.env, in.session); err != nil || !t.o.isSignedIn(ex) {
			t.refused++
			return nil, "signing in ended on " + in.landing + ", which isn't signed in: " + codeRefused
		}
	}
	t.refused = 0
	return in, ""
}

func (t *totpTester) location() finding.Location {
	return finding.Location{URL: t.acct.LoginURL(), Method: "POST"}
}

func (t *totpTester) emit(rule, key string, data map[string]string) {
	data["account"] = t.acct.Name
	t.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: t.location(), Key: key,
		Evidence: finding.Evidence{Data: data}})
}

// checkSecret reports a short secret, one sent to another site or shown
// again (from enrollment), and short recovery codes.
func (t *totpTester) checkSecret() {
	emitWeakCode(t.env, t.acct.LoginURL(), "recovery", t.acct.Recovery)
	if bits := len(t.key.Secret) * 8; bits < 128 {
		t.emit(rule2FAWeakSecret, "", map[string]string{"bits": strconv.Itoa(bits),
			"how": "the authenticator's secret is " + strconv.Itoa(bits) + " bits; RFC 4226 asks for at least 128"})
	}
	if e := t.acct.TOTPEnrollment; e != nil {
		if !e.Reauth {
			t.env.Emit(finding.Finding{RuleID: ruleSetupNoReauth, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: e.Page},
				Evidence: finding.Evidence{Data: map[string]string{"account": t.acct.Name, "page": e.Page,
					"how": "an authenticator app was set up from " + e.Page + " without the password being asked for again, in a session " +
						"that had just signed in (a site that asks again only for older sessions behaves this way too)"}}})
		}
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

func cookieValues(header string) []string {
	var out []string
	for _, p := range strings.Split(header, ";") {
		if _, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && len(v) >= 8 {
			out = append(out, v)
		}
	}
	return out
}

// waitFreshStep waits for a time step no sign-in has used a code from, with
// at least need left of it.
func (t *totpTester) waitFreshStep(ctx context.Context, need time.Duration) (int64, error) {
	for {
		now := totp.Now()
		step := t.key.Step(now)
		usedMu.Lock()
		used := usedSteps[keyID(t.key)] >= step
		usedMu.Unlock()
		if !used && t.key.StepEnds(step).Sub(now) >= need {
			return step, nil
		}
		if err := totp.Sleep(ctx, t.key.StepEnds(step).Sub(totp.Now())+200*time.Millisecond); err != nil {
			return 0, err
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
		t.reused = true
		t.emit(rule2FAReuse, "", map[string]string{"how": "the same code signed in twice, within its 30 seconds"})
	}
}

// testWindow signs in with codes well before and after now.
func (t *totpTester) testWindow(ctx context.Context) {
	t.room(ctx, 4)
	var accepted []string
	for _, off := range []int{-10, -totpWindowOffsetStep, totpWindowOffsetStep, 10} {
		if ctx.Err() != nil {
			return
		}
		o := off
		_, problem := t.signIn(ctx, func(context.Context) (string, error) {
			return t.key.Code(t.key.Step(totp.Now()) + int64(o)), nil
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
		t.recoveryReused = true
		t.emit(rule2FARecovery, "", map[string]string{"how": "a recovery code signed in twice"})
	}
}

// testLockout enters maxWrongCodes wrong codes, then the right one; it
// reports whether the account is locked out after.
func (t *totpTester) testLockout(ctx context.Context) bool {
	wrong := func(context.Context) (string, error) { return t.wrong(), nil }
	t.room(ctx, maxWrongCodes) // so that what's counted is the site's limit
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
	_, problem := t.signIn(ctx, t.code)
	if problem == "" && refused == maxWrongCodes {
		t.emit(rule2FANoLockout, "", map[string]string{"wrong_codes": strconv.Itoa(refused),
			"how": strconv.Itoa(refused) + " wrong codes in a row, then the right one signed in"})
		return false
	}
	if problem != "" {
		t.env.Note("after " + strconv.Itoa(refused) + " wrong codes, " + t.acct.Name + " no longer signs in (" + problem +
			"): the site limits them; turning the app off not tested")
		t.testLimitAddress(ctx, refused)
		if t.second != nil {
			t.second.testLimitRace(ctx, refused)
		}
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
	how := "without the password or a code, in a session " +
		"that had just signed in (a site that asks again only for older sessions behaves this way too)"
	confidence := finding.ConfidenceFirm
	if asked {
		// It asks: does it check the answer?
		if !tab.AnswerReauth(ctx, randomPassword(), t.wrong()) {
			return
		}
		how = "with a wrong password (or code): the page asks for one, and the site doesn't check it"
		confidence = finding.ConfidenceCertain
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
	t.env.Emit(finding.Finding{RuleID: rule2FADisable, Confidence: confidence, Location: t.location(),
		Evidence: finding.Evidence{Data: map[string]string{"account": t.acct.Name, "page": e.Page,
			"how": "the authenticator app was turned off from " + e.Page + " " + how}}})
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

// minCodeBits is the least a recovery or emailed code may carry: ASVS
// V6.5.4 asks for 20 bits, and counts six random digits (19.9) as enough.
const minCodeBits = 19.5

// codeBits estimates what each code carries: its length, less separators,
// times the bits of the alphabet the codes draw from (digits; hex, told
// only from several codes; one case of letters and digits; both cases).
func codeBits(codes []string) (float64, string) {
	shortest := 0
	digits, hex, lower, upper := true, len(codes) > 1, false, false
	for _, c := range codes {
		n := 0
		for _, r := range c {
			switch {
			case r >= '0' && r <= '9':
			case r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F':
				digits = false
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				digits, hex = false, false
			default:
				continue // a separator
			}
			lower = lower || r >= 'a' && r <= 'z'
			upper = upper || r >= 'A' && r <= 'Z'
			n++
		}
		if shortest == 0 || n < shortest {
			shortest = n
		}
	}
	size, name := 36.0, "letters and digits"
	switch {
	case digits:
		size, name = 10, "digits"
	case hex && (!lower || !upper):
		size, name = 16, "hexadecimal"
	case lower && upper:
		size, name = 62, "letters of both cases and digits"
	}
	return float64(shortest) * math.Log2(size), name
}

// emitWeakCode reports codes under minCodeBits: what kind they are
// ("recovery", "emailed sign-in"), at the sign-in page.
func emitWeakCode(env *engine.Env, at, kind string, codes []string) {
	bits, alphabet := codeBits(codes)
	if len(codes) == 0 || bits >= minCodeBits {
		return
	}
	b := strconv.FormatFloat(bits, 'f', 1, 64)
	env.Emit(finding.Finding{RuleID: ruleWeakCode, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: at}, Key: kind,
		Evidence: finding.Evidence{Data: map[string]string{"kind": kind, "bits": b, "alphabet": alphabet,
			"length": strconv.Itoa(len(strings.Map(func(r rune) rune {
				if r == '-' || r == ' ' {
					return -1
				}
				return r
			}, codes[0]))),
			"how": "the " + kind + " codes carry about " + b + " bits each (" + alphabet + "); ASVS asks for at least 20"}}})
}

// testReset resets the account's password through its email (an inbox),
// then signs in with the new password alone: a reset that leaves the
// browser signed in, or after which no code is asked, gets past the second
// factor with the email alone (ASVS V6.4.3). True when the second factor
// is off: the tests after need it.
func (t *totpTester) testReset(ctx context.Context) bool {
	in := t.env.Settings.Inbox
	email := t.acct.EmailOf()
	if in == nil || email == "" || t.o == nil {
		return false
	}
	r := &resetter{env: t.env, in: in, pool: t.pool, acct: t.acct, email: email}
	if problem := r.find(ctx); problem != "" {
		t.env.Note("a password reset with two-factor authentication on not tested: " + problem)
		return false
	}
	m, problem := r.request(ctx, nil, nil, in.Timeout())
	if problem == "" && m.link == "" {
		problem = "the reset email had no link"
	}
	if problem != "" {
		t.env.Note("a password reset with two-factor authentication on not tested: " + problem)
		return false
	}
	pw, sess, ok := r.setPassword(ctx, m.link)
	if !ok {
		t.env.Note("a password reset with two-factor authentication on not tested: the reset link's page took no password")
		return false
	}
	loc := r.location(m.ex)
	emit := func(ex *httpx.Exchange, how string) {
		ev := ex.Evidence()
		ev.Data = map[string]string{"account": t.acct.Name, "email": email, "checked_at": t.o.url, "how": how}
		t.env.Emit(finding.Finding{RuleID: rule2FAResetBypass, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev})
	}
	if sess != nil {
		if ex, err := t.o.get(ctx, t.env, sess); err == nil && t.o.isSignedIn(ex) {
			emit(ex, "setting a new password through the emailed reset link signed the browser in, without the code")
		}
	}
	// The new password alone: a code asked is the second factor still on.
	try := *t.acct
	form := *t.acct.Form
	form.Password = auth.NewSecret(pw)
	try.Form = &form
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return false
	}
	defer tab.Close()
	asked := false
	stop := errors.New("stopped at the code prompt")
	signed, problem := signInWith(withCode(ctx, func(context.Context) (string, error) {
		asked = true
		return "", stop
	}), t.env, tab, &try, try.User(), pw, false)
	if asked {
		t.acct.Form.Password = auth.NewSecret(pw)
		return false
	}
	if problem != "" || signed == nil {
		t.env.Log.Debug("totp: signing in after a reset", "problem", problem)
		// Not signed in, and no code asked: with the code, to keep the
		// account's password right.
		if _, p := signInAccount(ctx, t.env, &try, signInApart); p == "" {
			t.acct.Form.Password = auth.NewSecret(pw)
		} else {
			t.env.Note("a password reset with two-factor authentication on not tested: the new password didn't sign in (" + p + ")")
		}
		return false
	}
	t.acct.Form.Password = auth.NewSecret(pw)
	ex, err := t.o.get(ctx, t.env, signed.session)
	if err != nil || !t.o.isSignedIn(ex) {
		return false
	}
	emit(ex, "after the password was reset through the emailed link, the new password alone signed in: the reset turned two-factor authentication off")
	return true
}
