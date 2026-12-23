package auth

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(EmailCode{}) }

const (
	ruleEmailCodeNoLimit    = "auth.email-code.no-limit"
	ruleEmailCodeReusable   = "auth.email-code.reusable"
	ruleEmailCodeNotBound   = "auth.email-code.not-bound"
	ruleEmailCodeSuperseded = "auth.email-code.superseded"
	ruleEmailCodeInResponse = "auth.email-code.in-response"
)

// maxWrongEmailCodes is how many wrong codes are entered at one prompt
// (fewer in tests).
var maxWrongEmailCodes = 30

// EmailCode tests the code a site emails as a second factor after the
// password, each time signed in with the password first:
//
//   - the code in the site's own answers, before it's entered;
//   - the code step sent with a wrong code, none, or an empty one;
//   - a code that signed in once, in another sign-in;
//   - the code emailed for one sign-in, in another (ASVS V6.6.2);
//   - a code, once the prompt's "send another" sent the next;
//   - the password alone, by other ways in (see testWaysIn);
//   - maxWrongEmailCodes wrong codes at one prompt, then the code the site
//     emailed. Signing in then is a code that can be guessed: nothing stops
//     the guessing of the one code a sign-in sends (six digits are a
//     million guesses, made in minutes);
//   - where wrong codes end the sign-in: more of them sent at once, and as
//     many again in one new sign-in after another.
//
// It uses an account the scan registered (never one it was given: the
// wrong codes may lock it), and runs before auth.lockout, which may lock
// it for good.
type EmailCode struct{}

func (EmailCode) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.email-code",
		Name: "Emailed sign-in codes",
		Description: "With an account the scan registered whose sign-in emails a code after the password: looks for the code in " +
			"the site's answers; enters none, a wrong one, a used one, another sign-in's, and one a newer replaced; tries the " +
			"password alone by other ways in; and enters thirty wrong codes at one prompt (or, where that ends the sign-in, " +
			"at once, and over several sign-ins), then the emailed one. Needs register: and an inbox.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		After:         []string{"auth.sessions", "auth.password-reset", "auth.mfa-bypass", "auth.totp", "auth.account-lifecycle"},
		Tags:          []string{"auth", "browser", "2fa", "brute-force"},
		Rules: []string{ruleEmailCodeNoLimit, ruleEmailCodeReusable, ruleEmailCodeNotBound, ruleEmailCodeSuperseded,
			ruleEmailCodeInResponse, ruleCodeNotChecked, ruleOtherWayIn, ruleLimitBypass},
	}
}

// emailCodeAccount is the first account the scan registered that signs in
// with a form, without an authenticator app (whose code isn't emailed).
func emailCodeAccount(cfg *auth.Config) *auth.Account {
	if cfg == nil {
		return nil
	}
	for _, a := range cfg.Accounts {
		if _, totp := a.TOTPKey(); a.Registered && a.Form != nil && !totp && a.EmailOf() != "" {
			return a
		}
	}
	return nil
}

func (EmailCode) Run(ctx context.Context, env *engine.Env) error {
	acct := emailCodeAccount(env.Settings.Auth)
	in := env.Settings.Inbox
	if acct == nil || in == nil {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	// A sign-in first: does the site email a code at all, and which page
	// shows signed in?
	first, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" || first.codeSource != "email" {
		return nil
	}
	digits := len(first.emailedCode)
	if digits == 0 || strings.Trim(first.emailedCode, "0123456789") != "" {
		return nil
	}
	// The tests of a code step, with codes the site emails.
	t := &totpTester{env: env, pool: pool, acct: acct, digits: digits}
	t.o = t.crossSessionOracle(ctx, first)
	if t.o == nil {
		return nil
	}
	o := t.o
	if t.testWrongCode(ctx) {
		return nil // any code signs in: the rest says nothing
	}
	t.testCodeStep(ctx)
	t.testWaysIn(ctx, first)
	t.testEmailedAgain(ctx, first.emailedCode)
	t.room(ctx, maxWrongEmailCodes)
	wrong := func(context.Context) (string, error) {
		for {
			if c := randomDigits(digits); c != first.emailedCode {
				return c, nil
			}
		}
	}

	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	mark, err := in.Mark(ctx)
	if err != nil {
		return nil
	}
	// The password, then one wrong code: the sign-in stops at the prompt.
	if _, problem := signInWith(withCode(ctx, wrong), env, tab, acct, acct.User(), acct.Password(), false); problem == "" ||
		!strings.Contains(problem, codeRefused) {
		return nil
	}
	refused := 1
	for refused < maxWrongEmailCodes && ctx.Err() == nil && tab.AsksForCode() {
		a := tab.Attempt()
		if err := tab.SubmitCode(ctx, a, wrong); err != nil {
			break
		}
		refused++ // entered, whether the prompt stays or goes
		if !a.CodeAsked {
			break
		}
	}
	if refused < maxWrongEmailCodes || !tab.AsksForCode() {
		env.Note("after " + strconv.Itoa(refused) + " wrong emailed codes in one sign-in, the site stopped asking for one: it " +
			"limits them")
		tab.Close()
		if !t.testEmailRace(ctx, refused) {
			t.testEmailLimitReset(ctx, refused)
		}
		return nil
	}
	read, _ := codeSource(env, acct, &mark)
	if read == nil {
		return nil
	}
	a := tab.Attempt()
	if err := tab.SubmitCode(ctx, a, read); err != nil || a.CodeAsked {
		env.Note("after " + strconv.Itoa(refused) + " wrong emailed codes in one sign-in, the emailed one was refused: the " +
			"site limits them")
		return nil
	}
	c, _, err := tab.Cookies(env.Target)
	if err != nil || c == "" {
		return nil
	}
	ex, err := o.get(ctx, env, &httpx.Session{Cookie: c, Secrets: cookieValues(c)})
	if err != nil || !o.isSignedIn(ex) {
		return nil
	}
	env.Emit(finding.Finding{RuleID: ruleEmailCodeNoLimit, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: first.page.String(), Method: "POST"},
		Evidence: finding.Evidence{Data: map[string]string{"account": acct.Name, "wrong_codes": strconv.Itoa(refused),
			"digits": strconv.Itoa(digits),
			"how": fmt.Sprintf("in one sign-in, %d wrong codes were entered at the prompt for the emailed code, then the "+
				"emailed one signed in: nothing limits guessing the %d-digit code a sign-in sends", refused, digits)}}})
	return nil
}

// emailedPrompt signs in with the password in a tab of its own, stopping at
// the code prompt, and returns the tab, the sign-in, and the code emailed
// for it; nil when that didn't work. The caller closes the tab.
func (t *totpTester) emailedPrompt(ctx context.Context) (*browser.Tab, *halfSession, string) {
	mark, err := t.env.Settings.Inbox.Mark(ctx)
	if err != nil {
		return nil, nil, ""
	}
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, nil, ""
	}
	half := halfSignIn(ctx, t.env, tab, t.acct)
	if half != nil {
		if read, _ := codeSource(t.env, t.acct, &mark); read != nil {
			if code, err := read(ctx); err == nil {
				return tab, half, code
			}
		}
	}
	tab.Close()
	return nil, nil, ""
}

// enter enters code at tab's prompt, and returns the page that shows it
// signed in, or nil.
func (t *totpTester) enter(ctx context.Context, tab *browser.Tab, code string) *httpx.Exchange {
	a := tab.Attempt()
	if err := tab.SubmitCode(ctx, a, func(context.Context) (string, error) { return code, nil }); err != nil || a.CodeAsked {
		return nil
	}
	var sessions []*httpx.Session
	for _, r := range a.Requests {
		for _, tok := range tokensIn([]byte(tab.ResponseBody(r))) {
			sessions = append(sessions, bearerSession("", tok))
		}
	}
	if c, _, err := tab.Cookies(t.env.Target); err == nil && c != "" {
		sessions = append(sessions, &httpx.Session{Cookie: c, Secrets: cookieValues(c)})
	}
	return t.anySignedIn(ctx, sessions)
}

func (t *totpTester) emitEmailCode(rule string, ex *httpx.Exchange, how string) {
	ev := finding.Evidence{}
	if ex != nil {
		ev = ex.Evidence()
	}
	ev.Data = map[string]string{"account": t.acct.Name, "how": how}
	t.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: t.location(), Evidence: ev})
}

// testEmailedAgain enters emailed codes where they shouldn't work: used,
// the code that signed in first, in a new sign-in; the code of a second
// sign-in, in the first; and a code that "send another" has replaced. It
// also looks for each sign-in's code in the site's own answers.
func (t *totpTester) testEmailedAgain(ctx context.Context, used string) {
	tabA, halfA, codeA := t.emailedPrompt(ctx)
	if tabA == nil {
		return
	}
	defer tabA.Close()
	if used != "" && used != codeA {
		if ex := t.enter(ctx, tabA, used); ex != nil {
			t.emitEmailCode(ruleEmailCodeReusable, ex, "an emailed code that had signed in once signed in again, in a new sign-in")
			// tabA is signed in: a new first sign-in for what follows.
			next, half, code := t.emailedPrompt(ctx)
			if next == nil {
				return
			}
			defer next.Close()
			tabA, halfA, codeA = next, half, code
		}
	}
	tabB, halfB, codeB := t.emailedPrompt(ctx)
	if tabB == nil || codeA == codeB {
		return
	}
	defer tabB.Close()
	// In both sign-ins' answers, each its own code: no coincidence.
	if hasCode(halfA, codeA) && hasCode(halfB, codeB) {
		t.emitEmailCode(ruleEmailCodeInResponse, nil, "the site's answers to the password held the code it emailed, in two sign-ins, each its own: "+
			"whoever has the password reads the code there, and needs no mailbox")
	}
	mark, err := t.env.Settings.Inbox.Mark(ctx)
	if err != nil {
		return
	}
	if tabB.ResendCode(ctx) && tabB.AsksForCode() {
		if read, _ := codeSource(t.env, t.acct, &mark); read != nil {
			if codeC, err := read(ctx); err == nil && codeC != codeB {
				if ex := t.enter(ctx, tabB, codeB); ex != nil {
					t.emitEmailCode(ruleEmailCodeSuperseded, ex, "after the prompt's \"send another code\" sent a new one, the code before it still signed in")
					// B is signed in, its codes spent: one more sign-in.
					next, _, code := t.emailedPrompt(ctx)
					if next == nil {
						return
					}
					defer next.Close()
					codeC = code
				}
				codeB = codeC
			}
		}
	}
	// B's newest code, in A, the older sign-in.
	if ex := t.enter(ctx, tabA, codeB); ex != nil {
		t.emitEmailCode(ruleEmailCodeNotBound, ex, "the code emailed for one sign-in was entered in another, begun before it in another browser, and signed that in")
	}
}

func hasCode(h *halfSession, code string) bool {
	re, err := regexp.Compile(`(^|[^0-9A-Za-z])` + regexp.QuoteMeta(code) + `($|[^0-9A-Za-z])`)
	return err == nil && slices.ContainsFunc(h.answers, re.MatchString)
}

// testEmailRace, where limit wrong codes end a sign-in, sends more at once
// in one, and the emailed one behind them. It reports whether that got
// around the limit.
func (t *totpTester) testEmailRace(ctx context.Context, limit int) bool {
	mark, err := t.env.Settings.Inbox.Mark(ctx)
	if err != nil {
		return false
	}
	typed := t.wrong()
	h := t.holdCode(ctx, typed, false)
	read, _ := codeSource(t.env, t.acct, &mark)
	if h == nil || read == nil {
		return false
	}
	code, err := read(ctx)
	if err != nil {
		return false
	}
	return t.emitLimitRace(ctx, h, typed, code, limit, "ended a sign-in")
}

// maxLimitSignIns bounds the sign-ins testEmailLimitReset makes.
const maxLimitSignIns = 8

// testEmailLimitReset, where limit wrong codes end a sign-in, enters as
// many in one new sign-in after another, up to maxWrongEmailCodes in all,
// and then signs in with the emailed code: the limit is each sign-in's,
// and starting again lifts it.
func (t *totpTester) testEmailLimitReset(ctx context.Context, limit int) {
	total, signIns := limit, 1
	for total < maxWrongEmailCodes && signIns < maxLimitSignIns && ctx.Err() == nil {
		tab, err := t.pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return
		}
		entered := 0
		if halfSignIn(ctx, t.env, tab, t.acct) != nil {
			for entered < limit && tab.AsksForCode() {
				if tab.SubmitCode(ctx, tab.Attempt(), func(context.Context) (string, error) { return t.wrong(), nil }) != nil {
					break
				}
				entered++
			}
		}
		tab.Close()
		if entered < limit {
			t.env.Note("after " + strconv.Itoa(total+entered) + " wrong emailed codes over " + strconv.Itoa(signIns+1) +
				" sign-ins, the site limits them for the account")
			return
		}
		total += entered
		signIns++
	}
	if signIns < 3 {
		return
	}
	in, problem := signInAccount(ctx, t.env, t.acct, signInApart)
	if problem != "" || !in.codeSent {
		return
	}
	t.emit(ruleLimitBypass, "new sign-in", map[string]string{"wrong_codes": strconv.Itoa(total), "sign_ins": strconv.Itoa(signIns),
		"limit": strconv.Itoa(limit), "how": fmt.Sprintf("%d wrong codes ended each sign-in, but nothing counted them over sign-ins: %d were "+
			"entered in %d, and the account signed in after", limit, total, signIns)})
}
