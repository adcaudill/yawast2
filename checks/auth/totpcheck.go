package auth

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/network"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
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

// The rounds that confirm nothing limits wrong codes (see confirmNoLimit):
// how many codes one enters at most, how many the site may hold back in a
// row before the right one is entered, and how many rounds there are where
// the site said it held some back.
const (
	confirmCodes    = 10
	confirmHeld     = 3
	confirmHeldRuns = 2
)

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
//     or slowing down: six digits can be guessed), confirmed by more, for
//     a delay that had just run out (confirmNoLimit);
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
		Description: "Signs in again and again with accounts it registers and sets an authenticator app up on " +
			"(register.totp): before the code, with a used, old, or wrong code, with a recovery code twice, with one code " +
			"(and one recovery code) in several sessions at once, after a " +
			"password reset; with no code, or another account's; by other ways in (HTTP Basic, an API, an emailed link); and " +
			"checks the secret, the recovery codes, \"remember this device\", the limit on wrong codes, and setting up and " +
			"turning off the app. Registers three accounts, tested at once: a site takes one code from each in 30 seconds. Needs register: {totp: true}.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth", "browser", "2fa"},
		Rules: []string{rule2FAReuse, rule2FAWindow, rule2FANoLockout, rule2FAWeakSecret, rule2FASecretLeak,
			rule2FARecovery, rule2FADisable, rule2FASecretShown, rule2FAWeakRecovery, rule2FAResetBypass, rule2FACodeRace,
			rule2FARecoveryRace, ruleCodeNotChecked, ruleNotRotated, ruleOldRecovery, ruleOtherWayIn, ruleTrustOther, ruleTrustKept,
			ruleOtherAccount, ruleChangeBeforeCode, ruleSetupNoReauth, ruleSetupUnverified, ruleMFASessionsKept, ruleLimitBypass},
	}
}

// Apart: it registers the accounts it tests.
func (TOTPChecks) Apart(env *engine.Env) bool {
	c := env.Settings.Auth
	return c != nil && c.Register != nil && c.Register.TOTP && env.Settings.Inbox != nil
}

func (TOTPChecks) Run(ctx context.Context, env *engine.Env) error {
	if totpAccount(env.Settings.Auth) == nil {
		if r := env.Settings.Auth; r != nil && r.Register != nil && r.Register.TOTP {
			env.Note("two-factor authentication not tested: no registered account has an authenticator app (see the notes on registering)")
		}
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	m := &mfaRun{env: env, pool: pool, gate: make(chan struct{}), paired: make(chan struct{})}
	// Each on an account of its own: a site takes one code from each in 30
	// seconds, and most of the time goes to waiting for the next.
	env.Together(ctx,
		func() { m.codes(ctx) },
		func() { m.recovery(ctx) },
		func() { m.pairs(ctx) })
	m.limits(ctx)
	return nil
}

// mfaRun is the check's three parts, at work at once, and what they learn
// from each other.
type mfaRun struct {
	env  *engine.Env
	pool *browser.Pool
	// main's app is tested as it signs in, second's as it's set up and
	// against main's, and third's recovery codes and code step, and in
	// the end the limit on wrong codes; nil where its account wasn't made.
	main, second, third *totpTester
	mainFull            *signedIn
	off                 bool // a password reset turned main's second factor off
	// gate closes when main is known to sign in (sound: with nothing but
	// the right code), and paired when second no longer needs it.
	gate   chan struct{}
	sound  bool
	paired chan struct{}
}

// step runs one test, and logs how long it took.
func (m *mfaRun) step(ctx context.Context, name string, f func()) {
	if ctx.Err() != nil {
		return
	}
	start := time.Now()
	f()
	m.env.Log.Debug("two-factor test done", "test", name, "took", time.Since(start).Round(time.Second).String())
}

// after waits for ch, or for ctx to end.
func (m *mfaRun) after(ctx context.Context, ch <-chan struct{}) bool {
	defer idle.Wait(ctx, "a one-time code")()
	select {
	case <-ctx.Done():
		return false
	case <-ch:
		return true
	}
}

// account registers an account for these tests, sets an app up on it, and
// signs it in; nil, and why not, when that didn't work.
func (m *mfaRun) account(ctx context.Context, n int) (*totpTester, *signedIn, string) {
	r := m.env.Settings.Auth.Register
	acct, problem := registerOne(ctx, m.env, m.pool, m.env.Settings.Inbox, r, r.Accounts()+2+n)
	if problem != "" {
		return nil, nil, "registering it failed (" + problem + ")"
	}
	acct.Name = "registered-mfa-" + strconv.Itoa(n)
	m.env.Note("registered an account for the two-factor tests, which remains on the site: " + acct.Name + " (" + acct.EmailOf() + ")")
	if problem := enrollTOTP(ctx, m.env, m.pool, acct, r.TOTPURL, nil); problem != "" {
		return nil, nil, "setting up its authenticator app failed (" + problem + ")"
	}
	return m.tester(ctx, acct)
}

func (m *mfaRun) tester(ctx context.Context, acct *auth.Account) (*totpTester, *signedIn, string) {
	key, ok := acct.TOTPKey()
	if !ok {
		return nil, nil, "it has no authenticator app"
	}
	t := &totpTester{env: m.env, pool: m.pool, acct: acct, key: key}
	full, problem := t.signIn(ctx, nil)
	if problem != "" {
		return nil, nil, "signing in with the code failed (" + problem + ")"
	}
	t.o = t.crossSessionOracle(ctx, full)
	return t, full, ""
}

// codes tests the codes an app gives, then what a password reset and the
// app's settings do to it.
func (m *mfaRun) codes(ctx context.Context) {
	opened := false
	open := func() {
		if !opened {
			opened = true
			close(m.gate)
		}
	}
	defer open()
	t, full, problem := m.account(ctx, 1)
	if t == nil {
		// One the scan has: once the checks that use it are done.
		m.env.Log.Debug("two-factor tests: no account of their own", "problem", problem)
		m.env.AwaitLast(ctx, "auth.sessions", "auth.password-reset", "auth.mfa-bypass")
		if t, full, problem = m.tester(ctx, totpAccount(m.env.Settings.Auth)); t == nil {
			m.env.Note("two-factor authentication not tested: " + problem)
			return
		}
	}
	m.main, m.mainFull = t, full
	m.env.Note("two-factor authentication tested with " + t.acct.Name)
	t.checkSecret()
	m.step(ctx, "session ID", func() { t.testRotation(ctx, full) })
	any := false
	m.step(ctx, "wrong code", func() { any = t.testWrongCode(ctx) })
	if any {
		// Any code signs in: which ones do says nothing.
		off := false
		m.step(ctx, "reset", func() { off = t.testReset(ctx) })
		if !off {
			m.step(ctx, "turning it off", func() { t.testDisable(ctx) })
		}
		return
	}
	m.sound = true
	open()
	m.step(ctx, "code reuse", func() { t.testReuse(ctx) })
	if m.env.Parallel() && m.after(ctx, m.paired) {
		m.reset(ctx)
	}
}

// reset resets main's password, once the others are done with it.
func (m *mfaRun) reset(ctx context.Context) {
	t := m.main
	password := t.acct.Password()
	m.step(ctx, "reset", func() { m.off = t.testReset(ctx) })
	if m.off {
		return // the second factor is off: what's left tests it
	}
	if t.acct.Password() != password {
		m.step(ctx, "remembered device after a reset", func() { t.testTrustKept(ctx) })
	}
}

// recovery tests the recovery codes, the code step's request, and other
// ways in.
func (m *mfaRun) recovery(ctx context.Context) {
	t, full, problem := m.account(ctx, 3)
	if !m.after(ctx, m.gate) || !m.sound {
		return
	}
	if t == nil {
		m.env.Log.Debug("two-factor tests: recovery codes tested with the first account, last", "problem", problem)
		return // see limits
	}
	m.third = t
	m.recoveryTests(ctx, t, full)
}

func (m *mfaRun) recoveryTests(ctx context.Context, t *totpTester, full *signedIn) {
	m.step(ctx, "recovery code", func() { t.testRecovery(ctx) })
	m.step(ctx, "old recovery codes", func() { t.testOldRecovery(ctx) })
	m.step(ctx, "other ways in", func() { t.testWaysIn(ctx, full) })
	m.step(ctx, "code step", func() { t.testCodeStep(ctx) })
}

// pairs tests setting an app up, on an account made for it, and that
// account's sign-in with what main's gives.
func (m *mfaRun) pairs(ctx context.Context) {
	defer func() {
		select {
		case <-m.paired:
		default:
			close(m.paired)
		}
	}()
	var s *totpTester
	m.step(ctx, "setting an app up", func() { s = m.makeSecond(ctx) })
	if !m.after(ctx, m.gate) || !m.sound || s == nil || m.main.o == nil {
		return
	}
	t := m.main
	t.second = s
	m.step(ctx, "another account's code", func() { t.testOtherCode(ctx) })
	m.step(ctx, "another account named", func() { t.testSwitchAccount(ctx) })
	m.step(ctx, "another account's device", func() { t.testTrustOther(ctx) })
	close(m.paired)
	changed := false
	m.step(ctx, "changed before the code", func() { changed = s.testChangeBeforeCode(ctx) })
	if !changed { // else its second factor isn't what it was
		m.second = s
		// Here rather than on main: a site that takes a code from well
		// ahead refuses every earlier one after, for minutes.
		m.step(ctx, "window", func() { s.testWindow(ctx) })
	}
}

// limits enters wrong codes until the site stops them, which may end with
// the account locked, or the scan's address refused: when the other checks
// are done, but those that wait for this one.
func (m *mfaRun) limits(ctx context.Context) {
	if !m.sound || ctx.Err() != nil {
		return
	}
	t := m.main
	if !m.env.Parallel() {
		m.reset(ctx)
	}
	if m.second == nil && !m.off {
		m.step(ctx, "window", func() { t.testWindow(ctx) })
	}
	if m.third == nil && !m.off {
		m.recoveryTests(ctx, t, m.mainFull)
	}
	if m.third != nil && !m.off {
		// Turning main's app off needs it unlocked, and limits doesn't
		// need main.
		m.step(ctx, "turning it off", func() { t.testDisable(ctx) })
	}
	if m.third != nil {
		t = m.third
	} else if m.off {
		return
	}
	t.second = m.second
	// Several requests at once say nothing when a busy server takes them in
	// turn: the attack checks are done first.
	m.env.AwaitLast(ctx)
	t.reused = t.reused || m.main.reused
	m.step(ctx, "code race", func() { t.testCodeRace(ctx) })
	m.step(ctx, "recovery code race", func() { t.testRecoveryRace(ctx) })
	m.env.AwaitLast(ctx, "auth.sessions", "auth.password-reset", "auth.mfa-bypass")
	locked := false
	m.step(ctx, "limit on wrong codes", func() { locked = t.testLockout(ctx) })
	if m.third == nil {
		if locked {
			m.env.Note("turning the app off not tested: " + t.acct.Name + " is locked")
			return
		}
		m.step(ctx, "turning it off", func() { t.testDisable(ctx) })
	}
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
	refused atomic.Int64
}

// maxRefused is how many refused codes in a row the tests leave an account
// with, before the one that means to lock it: many sites stop at five.
const maxRefused = 4

// room signs in, which clears a site's count of wrong codes, when n more
// would take the account past maxRefused: locked, or slowed down, it would
// look sound to every test after.
func (t *totpTester) room(ctx context.Context, n int) {
	if r := int(t.refused.Load()); r > 0 && r+n > maxRefused {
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
		t.refused.Add(1)
		return in, problem
	}
	if code != nil && t.o != nil {
		if ex, err := t.o.get(ctx, t.env, in.session); err != nil || !t.o.isSignedIn(ex) {
			t.refused.Add(1)
			return nil, "signing in ended on " + in.landing + ", which isn't signed in: " + codeRefused
		}
	}
	t.refused.Store(0)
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
		id := keyID(t.key)
		free := usedSteps[id] < step && t.key.StepEnds(step).Sub(now) >= need
		if free {
			usedSteps[id] = step // taken: another part may sign the account in
		}
		usedMu.Unlock()
		if free {
			return step, nil
		}
		if err := totp.Sleep(ctx, t.key.StepEnds(step).Sub(totp.Now())+200*time.Millisecond); err != nil {
			return 0, err
		}
	}
}

// testReuse signs in with a code, then again with the same code at once.
func (t *totpTester) testReuse(ctx context.Context) {
	step, err := t.waitFreshStep(ctx, 22*time.Second)
	if err != nil {
		return
	}
	code := t.key.Code(step)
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

// wrongCode signs in with a wrong code. refused says the site refused it at
// the code prompt; held, that the page said it holds codes back (lockWords).
func (t *totpTester) wrongCode(ctx context.Context) (refused, held bool, problem string) {
	var text string
	_, problem = t.signIn(context.WithValue(ctx, refusalKey{}, &text), func(context.Context) (string, error) { return t.wrong(), nil })
	return strings.Contains(problem, codeRefused), lockWords.MatchString(text), problem
}

// confirmNoLimit, after the right code signed in behind many wrong ones,
// makes sure that wasn't the moment a limit had just run out. A limit may be
// a delay that grows with each wrong code (WordPress's Two Factor plugin: 2
// seconds, 4, 8, to 15 minutes), during which every code is refused, the
// right one too, and that any one try may miss. So it enters wrong codes
// again, and the right one while a delay would still run:
//
//   - where the page says codes are held back (saysHeld: it did so before,
//     and not at the first wrong code), just after the next code it judges,
//     whose delay is the longest yet, or after confirmHeld held in a row (a
//     lock for a fixed time);
//   - otherwise after confirmCodes of them, by when a growing delay is
//     longer than the time between two.
//
// It returns the right code's refusal ("" when it signed in each time), and
// how many wrong codes it entered; ok is false when that can't be told.
func (t *totpTester) confirmNoLimit(ctx context.Context, saysHeld bool) (problem string, entered int, ok bool) {
	rounds := 1
	if saysHeld {
		rounds = confirmHeldRuns
	}
	for range rounds {
		// The right code mustn't have to wait for the next time step: the
		// delay might run out meanwhile.
		if waitUnused(ctx, t.key) != nil {
			return "", entered, false
		}
		heldNow := 0
		for range confirmCodes {
			refused, held, problem := t.wrongCode(ctx)
			if problem == "" || ctx.Err() != nil {
				return "", entered, false
			}
			entered++
			if !refused {
				break // no code prompt any more
			}
			if !saysHeld {
				continue
			}
			if held {
				if heldNow++; heldNow >= confirmHeld {
					break
				}
			} else if heldNow > 0 {
				break // judged, after some were held back
			}
		}
		if _, problem = t.signIn(ctx, t.code); problem != "" {
			return problem, entered, ctx.Err() == nil
		}
	}
	return "", entered, true
}

// testLockout enters maxWrongCodes wrong codes, then the right one; it
// reports whether the account is locked out after. The right one signing in
// is confirmed (confirmNoLimit).
func (t *totpTester) testLockout(ctx context.Context) bool {
	t.room(ctx, maxWrongCodes) // so that what's counted is the site's limit
	refused := 0
	always, saysHeld := false, false // the page's words at any wrong code, and at later ones only
	for range maxWrongCodes {
		if ctx.Err() != nil {
			return false
		}
		atPrompt, held, problem := t.wrongCode(ctx)
		if problem == "" {
			return false // a wrong code signed in: something else is wrong; not this test's to say
		}
		if !atPrompt {
			break // no code prompt any more: locked, or slowed down
		}
		if refused == 0 {
			always = held
		}
		saysHeld = saysHeld || (held && !always)
		refused++
	}
	// The right code, once (a refusal now is the answer).
	_, problem := t.signIn(ctx, t.code)
	stopped := "the site limits them"
	if problem == "" && refused == maxWrongCodes {
		again, entered, ok := t.confirmNoLimit(ctx, saysHeld)
		if !ok {
			return false
		}
		if again == "" {
			t.emit(rule2FANoLockout, "", map[string]string{"wrong_codes": strconv.Itoa(refused + entered),
				"how": strconv.Itoa(refused) + " wrong codes in a row, then the right one signed in; " + strconv.Itoa(entered) +
					" more, and it signed in again"})
			return false
		}
		problem = again
		stopped = "the site limits them for a time (the right code had signed in once that ran out)"
	}
	if problem != "" {
		t.env.Note("after " + strconv.Itoa(refused) + " wrong codes, " + t.acct.Name + " no longer signs in (" + problem +
			"): " + stopped)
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
	// Turned off? Signing in no longer asks for a code.
	off := func() bool {
		in, problem := signInAccount(ctx, t.env, t.acct, signInApart)
		return problem == "" && !in.codeSent
	}
	// A page with a field to fill in isn't always asking: with the app off,
	// it may offer to set one up (WordPress, Joomla).
	done := off()
	if !done && asked {
		// It asks: does it check the answer?
		if !tab.AnswerReauth(ctx, randomPassword(), t.wrong()) {
			return
		}
		how = "with a wrong password (or code): the page asks for one, and the site doesn't check it"
		confidence = finding.ConfidenceCertain
	}
	if !done && (!asked || !off()) {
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
