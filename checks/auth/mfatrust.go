package auth

import (
	"context"
	"slices"
	"strings"

	"github.com/chromedp/cdproto/network"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleTrustOther = "auth.mfa.trust-other-account"
	ruleTrustKept  = "auth.mfa.trust-kept"
)

// keepTrust keeps the cookies a sign-in with "remember this device" ticked
// added on tab (t.trust) when, with them, the password alone then signs in.
func (t *totpTester) keepTrust(ctx context.Context, tab *browser.Tab, full *signedIn) {
	all, err := tab.ExportCookies()
	if err != nil {
		return
	}
	var trust []*network.CookieParam
	for _, c := range all {
		if !slices.Contains(full.cookies, c.Name) {
			trust = append(trust, c)
			t.env.HTTP.AddSecrets(c.Value)
		}
	}
	if len(trust) > 0 && t.trusted(ctx, t.acct, trust) {
		t.trust = trust
	}
}

// trusted signs acct in with its password in a browser that holds cookies,
// and reports whether it got in without being asked for a code.
func (t *totpTester) trusted(ctx context.Context, acct *auth.Account, cookies []*network.CookieParam) bool {
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return false
	}
	defer tab.Close()
	if err := tab.ImportCookies(cookies); err != nil {
		return false
	}
	return passwordAlone(ctx, t, tab, acct)
}

// passwordAlone reports whether acct's password signs in on tab with no
// second factor asked for.
func passwordAlone(ctx context.Context, t *totpTester, tab *browser.Tab, acct *auth.Account) bool {
	asked := false
	in, problem := signInWith(withCode(ctx, func(context.Context) (string, error) {
		asked = true
		return "", errAtPrompt
	}), t.env, tab, acct, acct.User(), acct.Password(), false)
	return problem == "" && in != nil && !asked && !in.codeSent
}

// asksForCode reports whether acct's sign-in asks for a code, in a new
// browser.
func asksForCode(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account) bool {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return false
	}
	defer tab.Close()
	return halfSignIn(ctx, env, tab, acct) != nil
}

func trustNames(cookies []*network.CookieParam) string {
	names := make([]string, 0, len(cookies))
	for _, c := range cookies {
		names = append(names, c.Name)
	}
	return strings.Join(names, ", ")
}

// testTrustOther signs the second account in with the first's trusted
// device: without a code, the trust is in the cookie, not tied to whom it
// was given.
func (t *totpTester) testTrustOther(ctx context.Context) {
	if len(t.trust) == 0 || !t.trusted(ctx, t.second.acct, t.trust) {
		return
	}
	t.emit(ruleTrustOther, "", map[string]string{"other_account": t.second.acct.Name, "cookies": trustNames(t.trust),
		"how": "the cookies \"remember this device\" set for one account let another's password sign in without its code"})
}

// testTrustKept, after the password was reset, signs in with the new one
// on the device remembered before.
func (t *totpTester) testTrustKept(ctx context.Context) {
	if len(t.trust) == 0 || !t.trusted(ctx, t.acct, t.trust) {
		return
	}
	t.env.Emit(finding.Finding{RuleID: ruleTrustKept, Confidence: finding.ConfidenceCertain, Location: t.location(),
		Evidence: finding.Evidence{Data: map[string]string{"account": t.acct.Name, "cookies": trustNames(t.trust),
			"how": "after the password was reset, a device remembered before still signed in without a code"}}})
}
