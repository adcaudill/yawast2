package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MFABypass{}) }

// MFABypass signs in with the password alone, stops where the site asks
// for the second factor (an authenticator's code, one it emails, or a
// security key), and tries what the browser holds then, its cookies and
// any token the site already gave it, on pages and API calls a visitor is
// refused: one that answers as it does signed in doesn't wait for the
// second factor (auth.totp.bypass).
//
// It only signs in and reads pages, so it tests the accounts the scan was
// given as well as those it registered.
type MFABypass struct{}

func (MFABypass) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.mfa-bypass",
		Name: "Access before the second factor",
		Description: "With an account that signs in with a second factor (an authenticator app, an emailed code, or a " +
			"security key): signs in with the password, stops where the second factor is asked for, and asks for pages and API " +
			"calls only a signed-in user is served, with the cookies and tokens the site had given by then.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		// Both sign in as the accounts, or change their passwords.
		After: []string{"auth.sessions", "auth.password-reset"},
		Tags:  []string{"auth", "browser", "2fa"},
		Rules: []string{rule2FABypass},
	}
}

// maxBypassAccounts bounds the accounts tested.
const maxBypassAccounts = 2

// secondFactorAccounts are the accounts that sign in with a second factor
// after a password, the scan's own first.
func secondFactorAccounts(env *engine.Env) []*auth.Account {
	cfg := env.Settings.Auth
	if cfg == nil {
		return nil
	}
	info, _ := engine.Get(env.KB, facts.Session)
	var out []*auth.Account
	for _, a := range cfg.Accounts {
		if a.Form == nil || a.Password() == "" || len(out) >= maxBypassAccounts {
			continue
		}
		_, totp := a.TOTPKey()
		if totp || a.Form.Passkey != nil || (info.CodeEmailed && a == cfg.Primary()) {
			out = append(out, a)
		}
	}
	return out
}

func (MFABypass) Run(ctx context.Context, env *engine.Env) error {
	accts := secondFactorAccounts(env)
	if len(accts) == 0 {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	for _, acct := range accts {
		tab, err := pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return nil
		}
		half := halfSignIn(ctx, env, tab, acct)
		tab.Close()
		if half == nil {
			env.Log.Debug("mfa bypass: no second factor asked for", "account", acct.Name)
			continue
		}
		full, problem := signInAccount(ctx, env, acct, signInApart)
		if problem != "" {
			env.Note("access before the second factor not tested with " + acct.Name + ": signing in with it failed (" + problem + ")")
			continue
		}
		testBypass(ctx, env, acct, full, half)
	}
	return nil
}

// testBypass tries half's sessions on the page that tells signed in from
// not, then on other pages a visitor is refused.
func testBypass(ctx context.Context, env *engine.Env, acct *auth.Account, full *signedIn, half *halfSession) {
	var extra []string
	if e := acct.TOTPEnrollment; e != nil && e.Page != "" {
		extra = append(extra, e.Page)
	}
	pages := privatePages(ctx, env, full, extra...)
	o := findOracle(ctx, env, full)
	if len(pages) == 0 && o == nil {
		env.Note("two-factor bypass not tested with " + acct.Name + ": no page tells signed in from not (set the account's check url)")
		return
	}
	var hit *httpx.Exchange
	var urls []string
	with := ""
	for _, s := range half.sessions {
		how := "the cookies the site had set"
		if s.Headers.Get("Authorization") != "" {
			how = "a token the site had already given"
		}
		if o != nil {
			if ex, err := o.get(ctx, env, s); err == nil && o.isSignedIn(ex) && !codeInput.Match(ex.Body) {
				hit, with, urls = ex, how, append(urls, o.url)
			}
		}
		for _, p := range pages {
			if ex := reached(ctx, env, []privatePage{p}, s); ex != nil && (o == nil || p.url != o.url) {
				if hit == nil {
					hit, with = ex, how
				}
				urls = append(urls, p.url)
			}
		}
		if hit != nil {
			break
		}
	}
	if hit == nil {
		return
	}
	ev := hit.Evidence()
	ev.Data = map[string]string{"account": acct.Name, "checked_at": urls[0], "reached": strings.Join(urls, ", "),
		"how": "signed in with the password, and with " + with + " by then, the browser reached what only a signed-in " +
			"user is served, without the second factor"}
	env.Emit(finding.Finding{RuleID: rule2FABypass, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: full.page.String(), Method: http.MethodPost}, Evidence: ev})
}
