package auth

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(EmailCode{}) }

const ruleEmailCodeNoLimit = "auth.email-code.no-limit"

// maxWrongEmailCodes is how many wrong codes are entered at one prompt
// (fewer in tests).
var maxWrongEmailCodes = 30

// EmailCode tests the code a site emails as a second factor after the
// password: in one session, signed in with the password, it enters
// maxWrongEmailCodes wrong codes at the code prompt, then the code the site
// emailed. Signing in then is a code that can be guessed: nothing stops
// the guessing of the one code a sign-in sends (six digits are a million
// guesses, made in minutes). A prompt that goes away, or a right code
// refused after the wrong ones, is the site limiting them.
//
// It uses an account the scan registered (never one it was given: the
// wrong codes may lock it), and runs before auth.lockout, which may lock
// it for good.
type EmailCode struct{}

func (EmailCode) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.email-code",
		Name: "Emailed sign-in codes",
		Description: "With an account the scan registered whose sign-in emails a code after the password: enters thirty wrong " +
			"codes at one code prompt, then the emailed one, and reports it signing in (nothing limits guessing the code). " +
			"Needs register: and an inbox.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		After:         []string{"auth.sessions", "auth.password-reset", "auth.totp", "auth.account-lifecycle"},
		Tags:          []string{"auth", "browser", "2fa", "brute-force"},
		Rules:         []string{ruleEmailCodeNoLimit},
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
	o := findOracle(ctx, env, first)
	digits := len(first.emailedCode)
	if o == nil || digits == 0 {
		return nil
	}
	wrong := func(context.Context) (string, error) {
		for {
			n, _ := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil))
			if c := fmt.Sprintf("%0*d", digits, n.Int64()); c != first.emailedCode {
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
