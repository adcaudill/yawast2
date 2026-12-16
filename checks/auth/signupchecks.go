package auth

import (
	"context"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleSignupEnum      = "auth.user-enum.registration"
	ruleUnverifiedLogin = "auth.registration.unverified-sign-in"
)

// unverifiedTried marks that a registration tried signing in before
// following its confirmation link: once a scan is enough.
var unverifiedTried = engine.NewKey[bool]("auth.unverified-tried")

// tryUnverified signs the account just registered in before its emailed
// confirmation link is followed, once a scan: the site asked for the
// address to be confirmed, and an account that works without it is one
// anybody can open in another person's name (and hold, ready for when
// that person signs up or signs in another way). It returns whether the
// account signed in, and as whom.
func tryUnverified(ctx context.Context, env *engine.Env, s *signup) (bool, string) {
	if s.passwordless || s.password == "" {
		return false, ""
	}
	if done, _ := engine.Get(env.KB, unverifiedTried); done {
		return false, ""
	}
	engine.Set(env.KB, unverifiedTried, true)
	for _, user := range []string{s.email, s.username} {
		if user == "" {
			continue
		}
		acct := &auth.Account{Name: "unconfirmed", Email: s.email, Registered: true,
			Form: &auth.Form{User: user, Password: auth.NewSecret(s.password)}}
		if in, problem := signInAccount(signInOnce(ctx), env, acct, signInApart); problem == "" && reallyIn(ctx, env, in) {
			return true, user
		}
	}
	return false, ""
}

// unconfirmedWords are what a page says to an account whose address isn't
// confirmed yet.
var unconfirmedWords = regexp.MustCompile(`(?i)(verify|confirm|activate)[^.\n]{0,40}(e-?mail|address|account)|` +
	`(e-?mail|address|account)[^.\n]{0,40}(not (yet )?(been )?(verified|confirmed|activated)|unverified|unconfirmed)|` +
	`check your (e-?mail|inbox)|resend`)

// reallyIn reports whether a sign-in's session is signed in to the site,
// not held at a page asking for the address to be confirmed: a page
// answers it as signed in, and differently without it (findOracle), and
// neither that page nor the one signing in led to asks for the address.
func reallyIn(ctx context.Context, env *engine.Env, in *signedIn) bool {
	if in == nil || in.session == nil || in.page == nil {
		return false
	}
	if in.landing != "" {
		if ex, err := env.HTTP.Get(httpx.WithSession(httpx.Unwatched(ctx), in.session), in.landing); err == nil &&
			unconfirmedWords.MatchString(visibleText(string(ex.Body))) {
			return false
		}
	}
	o := findOracle(ctx, env, in)
	return o != nil && !unconfirmedWords.MatchString(visibleText(string(o.signedIn.Body)))
}

// reportUnverified reports a registration that signed in before its
// confirmation link was followed.
func reportUnverified(env *engine.Env, acts []activation) {
	for _, a := range acts {
		if !a.unverified {
			continue
		}
		env.Emit(finding.Finding{RuleID: ruleUnverifiedLogin, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String()},
			Evidence: finding.Evidence{Data: map[string]string{"email": a.email, "signed_in_as": a.unverifiedAs,
				"how": "a new account signed in before the confirmation link the site emailed was followed"}}})
		return
	}
}

// testSignupEnum fills the sign-up form, once, with the address of an
// account the scan registered (a new username, and its own password), and
// reports the page saying the address is already registered: the form
// tells anyone which addresses have accounts. A site that says the same
// as for a new address (an email goes to the address either way) isn't
// reported.
func testSignupEnum(ctx context.Context, env *engine.Env, pool *browser.Pool, r *auth.Register, existing *auth.Account) {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	page := findSignupPage(ctx, env, tab, r.URL)
	if page == nil {
		return
	}
	s := &signup{env: env, tab: tab, r: r}
	s.newIdentity()
	s.email = existing.EmailOf()
	form, err := tab.FindSignup()
	if err != nil || !form.Found || form.Captcha {
		return
	}
	// The account's own password: a site that lets a sign-up replace an
	// account with the same address leaves it signing in as before.
	if existing.Form != nil {
		s.password = existing.Form.Password.Value()
	}
	if s.password == "" {
		s.password = randomPassword()
		env.HTTP.AddSecrets(s.password)
	}
	if _, err := tab.SubmitSignup(ctx, s.value); err != nil {
		return
	}
	said := tab.Text(1500)
	m := mailTaken.FindString(said)
	if m == "" {
		return
	}
	env.Emit(finding.Finding{RuleID: ruleSignupEnum, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: page.String(), Method: "POST"},
		Evidence: finding.Evidence{Data: map[string]string{"email": s.email, "said": truncate(strings.Join(strings.Fields(m), " "), 160),
			"how": "signing up with the address of an existing account, the sign-up page said it was taken; " +
				"signing up with a new one, it didn't"}}})
}
