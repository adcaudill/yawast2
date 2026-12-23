package auth

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleSignupEnum      = "auth.user-enum.registration"
	ruleUnverifiedLogin = "auth.registration.unverified-sign-in"
	ruleSignupCase      = "auth.registration.case-duplicate"
	ruleEmailMarkup     = "auth.registration.email-markup"
)

// unverifiedTried marks that a registration tried signing in before
// following its confirmation link: once a scan is enough.
var unverifiedTried = engine.NewKey[*atomic.Bool]("auth.unverified-tried")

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
	// Accounts are registered several at once: the first to come takes it.
	if engine.GetOrInit(env.KB, unverifiedTried, func() *atomic.Bool { return new(atomic.Bool) }).Swap(true) {
		return false, ""
	}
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

// signupWait is how long a sign-up's email is waited for, in the tests
// below.
var signupWait = 20 * time.Second

// signupOnce fills the sign-up form once, in a browser context of its own,
// with email and password (and a new username, and name), and returns what
// the page said after, and the sign-up page; "" for the page when there's
// no form to fill. name, if not empty, is the name given.
func signupOnce(ctx context.Context, env *engine.Env, pool *browser.Pool, r *auth.Register, email, password, name string) (string, *url.URL) {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return "", nil
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	page := findSignupPage(ctx, env, tab, r.URL)
	if page == nil {
		return "", nil
	}
	form, err := tab.FindSignup()
	if err != nil || !form.Found || form.Captcha || name != "" && !form.Has("name") && !form.Has("first") {
		return "", nil
	}
	s := &signup{env: env, tab: tab, r: r}
	s.newIdentity()
	s.email, s.password = email, password
	value := s.value
	if name != "" {
		value = func(f browser.SignupField) string {
			switch f.Role {
			case "name", "first":
				return name
			}
			return s.value(f)
		}
	}
	if _, err := tab.SubmitSignup(ctx, value); err != nil {
		return "", nil
	}
	said := tab.Text(1500)
	// The site's own passing trouble (a database locked under load) says
	// nothing about the address: tried again, later, on the form shown
	// again.
	for try := 1; try <= maxSignupTrouble && serverTrouble.MatchString(said) && !mailTaken.MatchString(said) && ctx.Err() == nil; try++ {
		if idle.Sleep(ctx, time.Duration(try)*signupTroubleWait, "the site to take sign-ups") != nil {
			return "", nil
		}
		if f, err := tab.FindSignup(); err != nil || !f.Found {
			break
		}
		if _, err := tab.SubmitSignup(ctx, value); err != nil {
			return "", nil
		}
		said = tab.Text(1500)
	}
	return said, page
}

// caseVariant is an address with its letters' case swapped: SCAN+X@LAB.TEST
// for scan+x@lab.test. Mail servers deliver it to the same mailbox.
func caseVariant(addr string) string {
	b := []rune(addr)
	for i, c := range b {
		switch {
		case unicode.IsLower(c):
			b[i] = unicode.ToUpper(c)
		case unicode.IsUpper(c):
			b[i] = unicode.ToLower(c)
		}
	}
	return string(b)
}

// testSignupEnum fills the sign-up form, once, with the address of an
// account the scan registered (a new username, and its own password: a
// site that let a sign-up replace an account with the same address leaves
// it signing in as before), and reports the page saying the address is
// already registered: the form tells anyone which addresses have accounts
// (auth.user-enum.registration). A site that says the same as for a new
// address isn't reported.
//
// Then it signs up with the address in the other case, and reports a site
// that takes it as a new account where it refused, or answered otherwise
// for, the address as it was: it said so, or the email it sent the variant
// (a link to the site) isn't the one the address got
// (auth.registration.case-duplicate). Two accounts reach one mailbox, and
// which one a reset, a sign-in, or a social sign-in reaches is the site's
// guess.
func testSignupEnum(ctx context.Context, env *engine.Env, pool *browser.Pool, r *auth.Register, existing *auth.Account) {
	in := env.Settings.Inbox
	addr := existing.EmailOf()
	password := ""
	if existing.Form != nil {
		password = existing.Form.Password.Value()
	}
	if password == "" || addr == "" || in == nil {
		return
	}
	// The email a sign-up with address brought within signupWait: nil if none.
	mailFor := func(mark inbox.Mark, address string) *inbox.Message {
		wctx, cancel := context.WithTimeout(ctx, signupWait)
		defer cancel()
		m, err := in.WaitFor(wctx, mark, address)
		if err != nil {
			return nil
		}
		return m
	}
	mark, err := in.Mark(ctx)
	if err != nil {
		return
	}
	said, page := signupOnce(ctx, env, pool, r, addr, password, "")
	if page == nil {
		env.Log.Debug("sign-up with an existing address not tested: no sign-up form filled", "email", addr)
		return
	}
	taken := mailTaken.FindString(said)
	env.Log.Debug("sign-up with an existing address", "email", addr, "taken", taken != "", "said", truncate(oneLine(said), 400))
	if taken != "" {
		env.Emit(finding.Finding{RuleID: ruleSignupEnum, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: page.String(), Method: "POST"},
			Evidence: finding.Evidence{Data: map[string]string{"email": addr, "said": truncate(strings.Join(strings.Fields(taken), " "), 160),
				"how": "signing up with the address of an existing account, the sign-up page said it was taken; " +
					"signing up with a new one, it didn't"}}})
	}
	first := mailFor(mark, addr)

	variant := caseVariant(addr)
	if variant == addr {
		return
	}
	vmark, err := in.Mark(ctx)
	if err != nil {
		return
	}
	vsaid, _ := signupOnce(ctx, env, pool, r, variant, password, "")
	if mailTaken.MatchString(vsaid) {
		return // the variant is the same address to the site
	}
	m := mailFor(vmark, variant)
	var how string
	switch {
	case m == nil:
		return
	case len(m.Links(env.Target.Hostname())) == 0:
		return // not a confirmation (a notice the account exists)
	case taken != "":
		how = "signing up with an existing account's address, the page said it was taken; with the same address in " +
			"the other case (" + variant + "), it didn't, and the site emailed it a link (" + strconv.Quote(m.Subject) + ")"
	case first == nil || first.Subject != m.Subject:
		was := "no email"
		if first != nil {
			was = strconv.Quote(first.Subject)
		}
		how = "signing up with an existing account's address brought " + was + "; with the same address in the other " +
			"case (" + variant + "), the site emailed it " + strconv.Quote(m.Subject) + ", with a link: it took it as a new account"
	default:
		return
	}
	env.Emit(finding.Finding{RuleID: ruleSignupCase, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: page.String(), Method: "POST"},
		Evidence: finding.Evidence{Data: map[string]string{"email": addr, "variant": variant, "how": how}}})
}

// testEmailMarkup signs up once more, with a name holding markup of
// yawast's own (struck-through text, harmless), and reports the email the
// site sends with that markup in it as it was typed: whoever signs up can
// put links and forms in the site's own email, to the address they give
// (anyone's), past filters that trust the site
// (auth.registration.email-markup). A sign-up form without a name isn't
// tested. The account made stays unconfirmed.
func testEmailMarkup(ctx context.Context, env *engine.Env, pool *browser.Pool, r *auth.Register) {
	in := env.Settings.Inbox
	if in == nil {
		return
	}
	tag := "yw" + randomString(8, "abcdefghijklmnopqrstuvwxyz0123456789")
	markup := "<s>" + tag + "</s>"
	addr := in.Address(tag)
	mark, err := in.Mark(ctx)
	if err != nil {
		return
	}
	pw := randomPassword()
	env.HTTP.AddSecrets(pw)
	if _, page := signupOnce(ctx, env, pool, r, addr, pw, "Scan "+markup); page == nil {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, signupWait)
	m, err := in.WaitFor(wctx, mark, addr)
	cancel()
	if err != nil {
		return
	}
	if !strings.Contains(m.HTML, markup) {
		return // escaped, left out, or no name in the email
	}
	env.Emit(finding.Finding{RuleID: ruleEmailMarkup, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: env.Target.String()},
		Evidence: finding.Evidence{Payload: "Scan " + markup, Data: map[string]string{"email": addr, "subject": m.Subject,
			"how": "signing up with " + markup + " in the name, the email the site sent (" + strconv.Quote(m.Subject) +
				") had that markup in its HTML as it was typed, not escaped"}}})
}
