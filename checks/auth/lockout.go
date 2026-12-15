package auth

import (
	"context"
	"strconv"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Lockout{}) }

const ruleLockoutMissing = "auth.lockout.missing"

// lockoutAttempts is how many wrong passwords the check enters: one more
// than the 10 PCI DSS allows before a lockout (8.3.4).
var lockoutAttempts = 11

// Lockout checks that repeated wrong passwords lock an account: with an
// account the scan registered (never one it was given), it signs in with
// eleven wrong passwords in a row, each in a session of its own, then with
// the right one, and reports the right one signing in. It runs after every
// other check that signs in, since a working lockout locks the account.
type Lockout struct{}

func (Lockout) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.lockout",
		Name: "Account lockout",
		Description: "With an account the scan registered, signs in with eleven wrong passwords, then the right one, and " +
			"reports the right one still signing in (no lockout after 10 attempts). Needs register.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		After: []string{"auth.sessions", "auth.totp", "auth.password-reset", "auth.password-returned", "auth.oauth-flow",
			"auth.ldap-login", "auth.password-exact"},
		Tags:  []string{"auth", "brute-force"},
		Rules: []string{ruleLockoutMissing},
	}
}

// lockoutAccount is the account to test: the last one the scan registered
// that signs in with a form.
func lockoutAccount(cfg *auth.Config) *auth.Account {
	if cfg == nil {
		return nil
	}
	var pick *auth.Account
	for _, a := range cfg.Accounts {
		if a.Registered && a.Form != nil && a.Form.Password.Value() != "" {
			pick = a
		}
	}
	return pick
}

func (Lockout) Run(ctx context.Context, env *engine.Env) error {
	acct := lockoutAccount(env.Settings.Auth)
	if acct == nil {
		if cfg := env.Settings.Auth; cfg != nil && len(cfg.Accounts) > 0 {
			env.Note("account lockout not tested: it needs an account the scan registered (register:), never one it was given")
		}
		return nil
	}
	if _, problem := signInAccount(ctx, env, acct, signInApart); problem != "" {
		env.Note("account lockout not tested: " + acct.Name + " doesn't sign in (" + problem + ")")
		return nil
	}
	refused := 0
	for range lockoutAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		wrong := *acct
		form := *acct.Form
		form.Password = auth.NewSecret(randomPassword())
		form.TOTP = nil
		wrong.Form = &form
		if _, problem := signInAccount(signInOnce(ctx), env, &wrong, signInApart); problem == "" {
			env.Note("account lockout not tested: a wrong password signed " + acct.Name + " in")
			return nil
		}
		refused++
	}
	if _, problem := signInAccount(ctx, env, acct, signInApart); problem != "" {
		env.Note("after " + strconv.Itoa(refused) + " wrong passwords, " + acct.Name + " no longer signs in with its own (" +
			problem + "): the site locks accounts (or slows sign-ins); how long for wasn't tested")
		return nil
	}
	env.Emit(finding.Finding{RuleID: ruleLockoutMissing, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: acct.LoginURL(), Method: "POST"},
		Evidence: finding.Evidence{Data: map[string]string{"account": acct.Name, "wrong_passwords": strconv.Itoa(refused),
			"how": strconv.Itoa(refused) + " wrong passwords in a row, each in a session of its own, then the right one signed in"}}})
	return nil
}
