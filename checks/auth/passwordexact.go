package auth

import (
	"context"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PasswordExact{}) }

const (
	rulePasswordCase      = "auth.password.case-insensitive"
	rulePasswordTruncated = "auth.password.truncated"
)

// PasswordExact checks that the site compares the password exactly as
// typed (ASVS V6.2.8): it signs in as the scan's account, in sessions of
// its own, with the password's letters' case swapped, and with a character
// added at the end. Either signing in means the server changed the password
// before comparing it (folded its case, or kept only its start), which
// leaves far fewer passwords to guess. It confirms first that the real
// password signs in. These are two wrong passwords for the scan's own
// account, apart from the budget of guesses other checks share: the
// account is the scan's, and a lockout check (which runs after this one)
// resets on the real sign-in before it.
type PasswordExact struct{}

func (PasswordExact) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.password-exact",
		Name: "Password compared exactly",
		Description: "Signs in as the scan's account with its password's case swapped, and with a character added, " +
			"and reports either signing in (the server folds case, or compares only part of the password). Two wrong " +
			"passwords for the scan's own account.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		After:         []string{"auth.sessions", "auth.totp", "auth.password-reset", "auth.password-returned", "auth.oauth-flow"},
		Tags:          []string{"auth"},
		Rules:         []string{rulePasswordCase, rulePasswordTruncated},
	}
}

// swapCase swaps the case of a password's letters.
func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsUpper(r):
			return unicode.ToLower(r)
		case unicode.IsLower(r):
			return unicode.ToUpper(r)
		}
		return r
	}, s)
}

func (PasswordExact) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.Auth == nil {
		return nil
	}
	acct := env.Settings.Auth.Primary()
	if acct == nil || acct.Form == nil || acct.Form.Password.Value() == "" {
		return nil // only a form's password can be varied
	}
	pw := acct.Form.Password.Value()
	if _, problem := signInAccount(ctx, env, acct, signInApart); problem != "" {
		env.Note("passwords compared exactly not tested: " + acct.Name + " doesn't sign in (" + problem + ")")
		return nil
	}
	with := func(p string) *auth.Account {
		v := *acct
		form := *acct.Form
		form.Password = auth.NewSecret(p)
		v.Form = &form
		return &v
	}
	try := func(rule, variant, how string) {
		if ctx.Err() != nil {
			return
		}
		if _, problem := signInAccount(signInOnce(ctx), env, with(variant), signInApart); problem != "" {
			return // refused, as it should be
		}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: acct.LoginURL(), Method: "POST"}, Key: rule,
			Evidence: finding.Evidence{Data: map[string]string{"account": acct.Name, "how": how}}})
	}
	if s := swapCase(pw); s != pw {
		try(rulePasswordCase, s, "the account's password with each letter's case swapped signed in")
	}
	try(rulePasswordTruncated, pw+"Z", "the account's password with a character added at the end signed in: the server "+
		"compares only part of what's typed")
	return nil
}
