package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// signupPaths are tried, after the target page, when no sign-up page is
// configured.
var signupPaths = []string{"/register", "/signup", "/sign-up", "/sign_up", "/join", "/user/sign_up", "/users/sign_up",
	"/user/register", "/account/register", "/accounts/signup", "/accounts/register", "/registration", "/auth/register",
	"/Identity/Account/Register", "/customer/account/create", "/members/signup", "/wp-login.php?action=register",
	"/index.php?option=com_users&view=registration"}

// signupLinks finds a page's links to its sign-up page (by text, label,
// or URL), same-origin, at most three.
const signupLinks = `(() => {
  const re = /sign ?up|register|create (an |your )?account|join|get started/i;
  const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const text = (a.textContent + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).trim();
    if (!re.test(text) || a.origin !== location.origin || out.includes(a.href)) continue;
    out.push(a.href);
    if (out.length === 3) break;
  }
  return JSON.stringify(out);
})()`

// confirmWords are words a page shows after signing up when an email
// must be confirmed first.
var confirmWords = regexp.MustCompile(`(?i)check your (e-?mail|inbox)|confirm|verif|activat|sent (you )?(an? )?(e-?mail|link|message)`)

// noConfirmWait is how long registration waits for a confirmation email
// when the page didn't say one was sent.
const noConfirmWait = 20 * time.Second

// noConfirmation marks that an account registered earlier in the scan got
// no email, and signed in: the site confirms none, and the next ones don't
// wait as long for it.
var noConfirmation = engine.NewKey[bool]("auth.no-confirmation")

// registerAccounts makes the accounts the auth section's register asks
// for, and adds those that sign in to the scan's accounts (the first as
// the scan's own when none is given).
func registerAccounts(ctx context.Context, env *engine.Env) {
	cfg := env.Settings.Auth
	r, in := cfg.Register, env.Settings.Inbox
	if in == nil {
		env.Note("registering accounts needs the inbox; none were made")
		return
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("registering accounts needs Chrome or Chromium (set --browser); none were made")
		return
	}
	made := make([]*auth.Account, r.Accounts())
	parts := make([]func(), len(made))
	for i := range made {
		parts[i] = func() {
			acct, problem := registerOne(ctx, env, pool, in, r, i+1)
			if problem != "" {
				env.Note(fmt.Sprintf("registering account %d of %d failed: %s", i+1, r.Accounts(), problem))
				return
			}
			if r.TOTP {
				enrollAndCheck(ctx, env, pool, acct, r.TOTPURL)
			}
			made[i] = acct
		}
	}
	env.Together(ctx, parts...)
	made = slices.DeleteFunc(made, func(a *auth.Account) bool { return a == nil })
	if len(made) == 0 {
		return
	}
	cfg.Add(made...)
	var names []string
	for _, a := range made {
		n := a.Name + " (" + a.EmailOf() + ")"
		if a.Form != nil && a.Form.TOTP != nil {
			n += " with an authenticator app"
		}
		names = append(names, n)
	}
	how := ""
	if r.Invite != nil {
		if by, err := cfg.Inviter(); err == nil {
			how = ", invited by " + by.Name
		}
	}
	env.Note("registered " + fmt.Sprint(len(made)) + " account(s) on the site" + how + ", which remain there: " + strings.Join(names, ", "))
	env.Observe(finding.Observation{Kind: "auth.registered", Subject: env.Target.String(), Value: fmt.Sprint(len(made)), Items: names})
}

// registerOne makes account i: by invitation (inviteOne), or through the sign-up form (and any later
// steps) in a browser context of its own, then the confirmation the site
// emails (a link, or a code), then a sign-in to show it works.
func registerOne(ctx context.Context, env *engine.Env, pool *browser.Pool, in *inbox.Inbox, r *auth.Register, i int) (*auth.Account, string) {
	if r.Invite != nil {
		return inviteOne(ctx, env, pool, in, r, i)
	}
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, "the headless browser could not start (" + err.Error() + ")"
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	page := findSignupPage(ctx, env, tab, r.URL)
	if page == nil {
		where := "the target page, the usual sign-up paths, or links to them"
		if r.URL != "" {
			where = r.URL
		}
		return nil, "no sign-up form (an address or username and a password, or an address alone, saying it signs up) found at " +
			where + " (set register.url, or register.invite when accounts are made by invitation)"
	}
	s := &signup{env: env, tab: tab, r: r}
	s.newIdentity()
	mark, err := in.Mark(ctx)
	if err != nil {
		return nil, err.Error()
	}
	if problem := s.fill(ctx); problem != "" {
		return nil, problem
	}
	env.HTTP.AddSecrets(s.password)

	act := activation{email: s.email}
	// A code asked for on the page: the one the site emails.
	if tab.AsksForCode() {
		a := tab.Attempt()
		err := tab.SubmitCode(ctx, a, func(ctx context.Context) (string, error) {
			m, err := in.WaitFor(ctx, mark, s.email)
			if err != nil {
				return "", err
			}
			if c := m.Code(); c != "" {
				act.code, act.at = c, time.Now()
				act.password, act.typed = passwordIn(m, s.password)
				return c, nil
			}
			return "", fmt.Errorf("the email to %s (%q) had no code", s.email, m.Subject)
		})
		if err != nil {
			return nil, "entering the code the site emails after signing up failed (" + err.Error() + ")"
		}
		s.confirmed = true
		// The rest of the sign-up after the code (Nextcloud: an address
		// and its code first, then a username and password).
		if f, ferr := tab.FindSignup(); ferr == nil && f.Found {
			if problem := s.fill(ctx); problem != "" {
				return nil, problem
			}
			env.HTTP.AddSecrets(s.password)
		}
	}

	// A confirmation link, if the site sends one, followed in the same
	// browser context: then a one-time login's button, and a page that
	// sets the password (or asks for it again).
	if !s.confirmed {
		wait := noConfirmWait
		if confirmWords.MatchString(s.said) || s.passwordless {
			wait = in.Timeout()
		} else if none, _ := engine.Get(env.KB, noConfirmation); none {
			wait = 3 * time.Second
		}
		wctx, cancel := context.WithTimeout(ctx, wait)
		m, werr := in.WaitFor(wctx, mark, s.email)
		cancel()
		if werr == nil {
			act.password, act.typed = passwordIn(m, s.password)
			if links := m.Links(env.Target.Hostname()); len(links) > 0 {
				// Before the link: does the account work unconfirmed?
				act.unverified, act.unverifiedAs = tryUnverified(ctx, env, s)
				act.link, act.at = links[0], time.Now()
				act.token = linkToken(links[0], s.email, s.username)
				addLinkSecrets(env, links[0])
				if err := tab.Navigate(ctx, links[0]); err == nil {
					s.confirmed = true
					tab.PressOnly(ctx)
					tab.Settle(ctx) // a page that submits itself is done before it's left
					if lf, err := tab.FindLogin(); err == nil && (!lf.Found || !lf.Identifier) {
						if set, _ := tab.SetPassword(ctx, s.password, browser.Identity{Email: s.email, Username: s.username}); set {
							s.passwordSet = true
						}
					}
				}
			}
		}
	}
	env.Log.Debug("signed up", "page", page.String(), "email", s.email, "confirmed", s.confirmed, "passwordless", s.passwordless,
		"text", truncate(s.said, 300))
	acct, problem := s.finish(ctx, act, i)
	if problem == "" && !s.confirmed && !s.passwordless && !confirmWords.MatchString(s.said) {
		engine.Set(env.KB, noConfirmation, true)
	}
	return acct, problem
}

// finish signs the new account in, to show it works, and keeps what its
// email gave (act) for the activation tests.
func (s *signup) finish(ctx context.Context, act activation, i int) (*auth.Account, string) {
	env := s.env
	acct := &auth.Account{Name: fmt.Sprintf("registered-%d", i), Email: s.email, Role: auth.RoleUser, Registered: true, Username: s.username}
	switch {
	case s.passwordless && !s.passwordSet && act.password != "" && !act.typed:
		// The site made the password, and emailed it: sign in with it.
		env.HTTP.AddSecrets(act.password)
		acct.Form = &auth.Form{User: s.email, Password: auth.NewSecret(act.password)}
	case s.passwordless && !s.passwordSet:
		acct.MagicLink = &auth.MagicLink{Email: s.email}
	default:
		acct.Form = &auth.Form{User: s.email, Password: auth.NewSecret(s.password)}
	}
	_, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" && acct.Form != nil && s.username != "" {
		acct.Form.User = s.username
		if _, p2 := signInAccount(ctx, env, acct, signInApart); p2 == "" {
			problem = ""
		}
	}
	if problem != "" && acct.Form != nil && acct.MagicLink == nil && acct.Password() == s.password {
		// A form that looked refused may have been taken, with the password
		// typed before the last: signing in tells.
		for i, tries := len(s.typed)-1, 2; i >= 0 && tries > 0 && problem != "" && ctx.Err() == nil; i-- {
			if s.typed[i] == s.password {
				continue
			}
			tries--
			acct.Form = &auth.Form{User: s.email, Password: auth.NewSecret(s.typed[i])}
			if _, p2 := signInAccount(ctx, env, acct, signInApart); p2 == "" {
				problem = ""
			}
		}
	}
	if problem != "" {
		why := "the new account didn't sign in (" + problem + ")"
		page := "sign-up page"
		if s.invited {
			page = "invitation's page"
		} else if !s.confirmed {
			why += "; no confirmation email reached " + s.email
		}
		if t := strings.TrimSpace(s.said); t != "" {
			why += "; the " + page + " said: " + truncate(strings.Join(strings.Fields(t), " "), 160)
		}
		return nil, why
	}
	if act.link != "" || act.code != "" || act.password != "" {
		act.account = acct.Name
		engine.Append(env.KB, activationsKey, act)
	}
	return acct, ""
}

// signup is one account's way through a site's sign-up.
type signup struct {
	env                    *engine.Env
	tab                    *browser.Tab
	r                      *auth.Register
	email, username        string
	password               string
	passwords              []string // shapes the form's rules allow, in order
	tried                  int
	typed                  []string // the passwords put in the form, in order
	said                   string   // what the page said after the last step
	passwordless           bool
	confirmed, passwordSet bool
	lettersOnly            bool
	invited                bool // by invitation: fill fills the page its link opens, for the address invited
	troubled               int  // sign-ups the site failed for a passing trouble of its own
}

// newIdentity takes a fresh address and username (the last one taken, or
// refused).
func (s *signup) newIdentity() {
	tag := "yw" + randomString(8, "abcdefghijklmnopqrstuvwxyz0123456789")
	s.email = s.env.Settings.Inbox.Address(tag)
	s.username = tag
	if s.lettersOnly {
		s.newUsername()
	}
}

// newUsername takes a fresh username, of letters only.
func (s *signup) newUsername() { s.username = "yw" + randomString(8, "abcdefghijklmnopqrstuvwxyz") }

// find looks for the form to fill: the sign-up's, or the one an
// invitation's link opens.
func (s *signup) find() (browser.SignupForm, error) {
	if s.invited {
		return s.tab.FindAccept()
	}
	return s.tab.FindSignup()
}

// gone reports whether the form is no longer shown, once the page is read.
func (s *signup) gone(ctx context.Context) bool {
	for range 3 {
		if form, err := s.find(); err == nil {
			return !form.Found
		}
		if idle.Sleep(ctx, time.Second, "the page after the sign-up") != nil {
			return false
		}
	}
	return false
}

// submit fills the form and sends it. It reports whether the site's answer
// was a success, by its status: the last request that sent something.
func (s *signup) submit(ctx context.Context) (bool, error) {
	if !slices.Contains(s.typed, s.password) {
		s.typed = append(s.typed, s.password)
	}
	send := s.tab.SubmitSignup
	if s.invited {
		send = s.tab.SubmitAccept
	}
	a, err := send(ctx, s.value)
	if err != nil {
		return false, err
	}
	for _, r := range slices.Backward(a.Requests) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			return r.Status >= 200 && r.Status < 300, nil
		}
	}
	return false, nil
}

// choosePassword takes the passwords that fit form's rules, the first to
// be used: false if none does.
func (s *signup) choosePassword(form browser.SignupForm) bool {
	for _, pw := range passwordCandidates(form.Rules) {
		if s.tab.PasswordFits(pw) {
			s.passwords = append(s.passwords, pw)
		}
	}
	if len(s.passwords) == 0 {
		return false
	}
	s.password = s.passwords[0]
	return true
}

// maxSignupSteps bounds the forms one sign-up fills: its steps, and its
// retries after a refusal.
const maxSignupSteps = 8

// maxSignupTrouble bounds the sign-ups tried again after the site failed
// one for a passing trouble of its own, waiting signupTroubleWait longer
// each time.
const (
	maxSignupTrouble  = 3
	signupTroubleWait = 5 * time.Second
)

var (
	pwRefused   = regexp.MustCompile(`(?i)pass ?word[^.\n]{0,100}(must|should|invalid|too (short|long|weak|common)|cannot|can't|only|at least|between|require|contain|special|character|strength|weak|match|enough|does not|doesn't|not meet|symbol)|(must|should)[^.\n]{0,60}pass ?word`)
	mailTaken   = regexp.MustCompile(`(?i)e-?mail[^.\n]{0,80}(already|taken|exists|in use|registered)`)
	mailRefused = regexp.MustCompile(`(?i)e-?mail[^.\n]{0,80}(invalid|not valid|not allowed|blocked|isn't valid|is not a valid|disallowed|banned)|(invalid|valid) e-?mail`)
	// The site's own passing trouble, not a refusal of what was typed
	// (Nextcloud on SQLite under a scan's load: "Unable to set user email:
	// ... database is locked").
	serverTrouble = regexp.MustCompile(`(?i)database is locked|deadlock|lock wait timeout|try again (?:later|in a)|temporar(?:il)?y (?:unavailable|error|problem)|service unavailable|too many requests|an exception occurred|internal server error|unexpected error`)
	userRefused   = regexp.MustCompile(`(?i)(user ?name|login|handle|screen name)[^.\n]{0,80}(taken|exists|in use|already|invalid|only|must|cannot|can't|letters|characters)`)
)

// maxTakenWait is how long, in seconds, a form whose answer was a success
// may still be shown before it counts as refused.
const maxTakenWait = 8

// fill fills the sign-up form and the steps after it until none is left
// (or a code is asked for), retrying a refused form with another password
// shape, address, or username as the page's errors say.
func (s *signup) fill(ctx context.Context) string {
	refusals := 0
	// What was last sent: when the form goes after it looked refused (a
	// hint read as an error while the site was still answering:
	// Metabase's), that's what the account was made with, not the next to
	// try.
	var sent struct{ email, username, password string }
	for step := 0; step < maxSignupSteps && ctx.Err() == nil; step++ {
		form, err := s.find()
		if err != nil || !form.Found {
			if step == 0 {
				return "the sign-up form went away"
			}
			s.email, s.username, s.password = sent.email, sent.username, sent.password
			return ""
		}
		if form.Captcha {
			return "the sign-up form has a CAPTCHA, which the scan can't solve"
		}
		// Passwordless unless a step asks for a password (a first step that
		// takes only the address is that, not a passwordless sign-up).
		if step == 0 && form.Passwordless {
			s.passwordless = true
		}
		if form.Has("password") {
			s.passwordless = false
		}
		if form.Has("password") && s.passwords == nil {
			if !s.choosePassword(form) {
				return "no password yawast makes fits the sign-up form's rules (" + truncate(form.Rules.Hint, 120) + ")"
			}
		}
		if s.password == "" {
			s.password = randomPassword() // set later from an emailed link, or never
		}
		shape := formShape(form)
		// Words the form itself has ("Confirm password") say nothing of a
		// next step.
		confirms := confirmWords.MatchString(s.tab.Text(1500))
		last := sent
		sent.email, sent.username, sent.password = s.email, s.username, s.password
		took, err := s.submit(ctx)
		if err != nil {
			if s.invited && step > 0 && refusals == 0 {
				// The invitation was taken up by the form before; this was
				// the sign-in page after it, still being drawn.
				s.email, s.username, s.password = last.email, last.username, last.password
				return ""
			}
			if step > 0 && s.gone(ctx) {
				// The page acted on the answer to the last submission while
				// the form was filled again: that one was taken.
				s.email, s.username, s.password = last.email, last.username, last.password
				s.said = s.tab.Text(1500)
				return ""
			}
			return "signing up failed (" + err.Error() + ")"
		}
		s.said = s.tab.Text(1500)
		if s.tab.AsksForCode() {
			return ""
		}
		next, err := s.find()
		if err != nil || !next.Found {
			return ""
		}
		if formShape(next) != shape || (!confirms && confirmWords.MatchString(s.said)) {
			continue // the next step
		}
		// The same form, perhaps while the page still acts on the answer
		// (Metabase's, whose hint reads as an error): once more, shortly,
		// or for longer when the site's answer was a success.
		tries := 1
		if took && s.tab.Errors() == "" {
			tries = maxTakenWait
		}
		for ; tries > 0 && err == nil && next.Found; tries-- {
			if idle.Sleep(ctx, time.Second, "the page to take the sign-up") != nil {
				return "signing up failed (" + ctx.Err().Error() + ")"
			}
			next, err = s.find()
		}
		if err != nil || !next.Found {
			s.said = s.tab.Text(1500)
			return ""
		}
		// The same form again: refused. Its errors say why. The site's own
		// trouble: tried again, later, as someone new (the account may have
		// been made before the error).
		if serverTrouble.MatchString(s.said) && !mailTaken.MatchString(s.said) && !s.invited && s.troubled < maxSignupTrouble {
			s.troubled++
			s.env.Log.Debug("sign-up failed on the site's side; trying again", "try", s.troubled, "said", truncate(strings.Join(strings.Fields(s.said), " "), 200))
			if idle.Sleep(ctx, time.Duration(s.troubled)*signupTroubleWait, "the site to take sign-ups") != nil {
				return "signing up failed (" + ctx.Err().Error() + ")"
			}
			s.newIdentity()
			step--
			continue
		}
		refusals++
		switch {
		case pwRefused.MatchString(s.said) && len(s.passwords) > 0:
			s.tried++
			if s.tried >= len(s.passwords) {
				return "the site refused every password yawast tried (" + truncate(firstMatch(pwRefused, s.said), 160) + ")"
			}
			s.password = s.passwords[s.tried]
		case mailTaken.MatchString(s.said) && !s.invited:
			s.newIdentity()
		case mailRefused.MatchString(s.said):
			return "the site refused the address " + s.email + " (" + truncate(firstMatch(mailRefused, s.said), 120) +
				"); if it refuses plus-addresses, give the inbox an address on a catch-all domain, or oob: true"
		case userRefused.MatchString(s.said):
			s.lettersOnly = true
			if s.invited {
				s.newUsername() // the invitation is for this address
			} else {
				s.newIdentity()
			}
		default:
			if refusals > 1 {
				return "the site refused the sign-up form (it said: " + truncate(strings.Join(strings.Fields(s.said), " "), 200) + ")"
			}
		}
	}
	return ""
}

// value answers a sign-up field.
func (s *signup) value(f browser.SignupField) string {
	if v, ok := s.r.Fields[f.Name]; ok {
		return v
	}
	if f.Label != "" {
		for name, v := range s.r.Fields {
			if strings.EqualFold(name, f.Label) {
				return v
			}
		}
	}
	switch f.Role {
	case "email", "email2":
		return s.email
	case "username":
		return s.username
	case "password":
		return s.password
	case "first":
		return "Scan"
	case "last":
		return "Tester"
	case "name":
		return "Scan Tester"
	case "terms", "radio", "sendmail":
		return "on"
	case "select":
		// The page's choice, if it made one (a language, a time zone):
		// the first option may be any of them.
		if f.Value != "" {
			return ""
		}
		if len(f.Options) > 0 {
			return f.Options[0]
		}
	case "date":
		return "1990-01-15"
	case "tel":
		if f.Required {
			return "5555550100"
		}
	case "number":
		return "1"
	case "url":
		return "https://example.com/"
	case "text":
		if f.Required {
			return "yawast"
		}
	}
	return ""
}

// formShape identifies a form by its action and its fields' roles and
// names: the same shape after submitting is the same form, refused.
func formShape(f browser.SignupForm) string {
	var parts []string
	for _, x := range f.Fields {
		parts = append(parts, x.Role+"="+x.Name)
	}
	return f.Action + "|" + strings.Join(parts, ",")
}

func firstMatch(re *regexp.Regexp, s string) string {
	return re.FindString(s)
}

func addLinkSecrets(env *engine.Env, link string) {
	secrets := []string{link}
	if u, err := url.Parse(link); err == nil {
		for _, vs := range u.Query() {
			for _, v := range vs {
				if len(v) >= 8 {
					secrets = append(secrets, v)
				}
			}
		}
	}
	env.HTTP.AddSecrets(secrets...)
}

var (
	noSymbols = regexp.MustCompile(`(?i)no (special|symbol)|without (special|symbol)|letters and (numbers|digits) only|only (letters|alphanumeric)|alphanumeric|may only contain (letters|a-z)|must not contain (special|symbol)`)
	rangeLen  = regexp.MustCompile(`(?i)(\d+)\s*(?:-|–|to|and)\s*(\d+)\s*(?:characters|chars|letters)`)
	maxLen    = regexp.MustCompile(`(?i)(?:at most|maximum(?: of)?|max(?:imum)?\.?|up to|no more than|not (?:be )?(?:more|longer) than)\s*(\d+)`)
	minLen    = regexp.MustCompile(`(?i)(?:at least|minimum(?: of)?|min(?:imum)?\.?|no (?:fewer|less) than)\s*(\d+)`)
)

// passwordCandidates returns passwords for a sign-up form, the strongest
// first, that fit what it says of its password: its input's minlength,
// maxlength, and pattern, and its hints ("8-16 characters", "letters and
// numbers only", "at least one symbol"). Shapes vary by length (20 down to
// 8) and by a symbol or none, so a server's unstated rule can be met by
// the next one.
func passwordCandidates(r browser.PasswordRules) []string {
	lo, hi := r.MinLength, r.MaxLength
	if m := rangeLen.FindStringSubmatch(r.Hint); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		lo, hi = max(lo, a), minNonZero(hi, b)
	}
	if m := maxLen.FindStringSubmatch(r.Hint); m != nil {
		b, _ := strconv.Atoi(m[1])
		hi = minNonZero(hi, b)
	}
	if m := minLen.FindStringSubmatch(r.Hint); m != nil {
		a, _ := strconv.Atoi(m[1])
		lo = max(lo, a)
	}
	symbolsFirst := !noSymbols.MatchString(r.Hint)
	var pattern *regexp.Regexp
	if r.Pattern != "" {
		pattern, _ = regexp.Compile("^(?:" + r.Pattern + ")$")
	}
	alnum := "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var out []string
	add := func(pw string) {
		if (lo > 0 && len(pw) < lo) || (hi > 0 && len(pw) > hi) || (pattern != nil && !pattern.MatchString(pw)) {
			return
		}
		for _, o := range out {
			if o == pw {
				return
			}
		}
		out = append(out, pw)
	}
	lengths := []int{20, 16, 12, 10, 8}
	if lo > 20 {
		lengths = append([]int{lo}, lengths...)
	}
	if hi > 0 && hi < 8 {
		lengths = append(lengths, hi)
	}
	// Two of each kind of character where there's room (some sites count
	// them: "at least two symbols"), and two sets of symbols, for a site
	// that allows only some.
	shape := func(n int, open, close string) string {
		if n >= 12 {
			return open + randomString(n-len(open)-len(close), alnum) + close
		}
		return open + randomString(n-len(open), alnum)
	}
	for _, n := range lengths {
		if symbolsFirst {
			add(shape(n, "Yw7!", "Qk4@"))
			add(shape(n, "Yw7-", "Qk4_"))
		}
		add(shape(n, "Yw7", "Qk4"))
	}
	if len(out) == 0 && lo > 0 {
		add("Yw7" + randomString(max(lo-3, 1), alnum))
	}
	return out
}

func minNonZero(a, b int) int {
	if a == 0 {
		return b
	}
	if b == 0 {
		return a
	}
	return min(a, b)
}

// findSignupPage loads the configured sign-up page, or the target, its and
// the sign-in page's sign-up links, and the usual paths, until one has a
// sign-up form.
func findSignupPage(ctx context.Context, env *engine.Env, tab *browser.Tab, configured string) *url.URL {
	var candidates []*url.URL
	if configured != "" {
		u, err := env.Target.Parse(configured)
		if err != nil {
			return nil
		}
		candidates = append(candidates, u)
	} else {
		candidates = append(candidates, env.Target)
		for _, p := range append([]string{"/login", "/signin", "/wp-login.php"}, signupPaths...) {
			if u, err := env.Target.Parse(p); err == nil {
				candidates = append(candidates, u)
			}
		}
	}
	seen := map[string]bool{}
	for i := 0; i < len(candidates) && ctx.Err() == nil; i++ {
		u := candidates[i]
		if seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		if err := tab.Navigate(ctx, u.String()); err != nil {
			continue
		}
		if f, err := tab.FindSignup(); err == nil && (f.Found || f.Captcha && configured != "") {
			loc, _ := browser.Evaluate[string](tab, "location.href")
			if p, err := url.Parse(loc); err == nil {
				return p
			}
			return u
		}
		if configured == "" && i < 3 {
			// The page's own sign-up links come before the guesses.
			var links []string
			if raw, err := browser.Evaluate[string](tab, signupLinks); err == nil && json.Unmarshal([]byte(raw), &links) == nil {
				var found []*url.URL
				here, _ := browser.Evaluate[string](tab, "location.href")
				hu, _ := url.Parse(here)
				for _, l := range links {
					lu, err := url.Parse(l)
					if err != nil || !strings.EqualFold(lu.Host, env.Target.Host) {
						continue
					}
					// Not the page itself: a site named "Register Lab" links
					// its home page by that name.
					if hu != nil && strings.TrimRight(lu.Path, "/") == strings.TrimRight(hu.Path, "/") && lu.RawQuery == hu.RawQuery {
						continue
					}
					found = append(found, lu)
				}
				candidates = append(append(append([]*url.URL{}, candidates[:i+1]...), found...), candidates[i+1:]...)
				if len(found) > 0 {
					continue
				}
			}
			// A control that opens the form on the same page (a dialog).
			if tab.PressSignupControl(ctx) {
				if f, err := tab.FindSignup(); err == nil && f.Found {
					loc, _ := browser.Evaluate[string](tab, "location.href")
					if p, err := url.Parse(loc); err == nil {
						return p
					}
					return u
				}
			}
		}
	}
	return nil
}

func randomString(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

// randomPassword is a password most policies accept: 20 characters, with
// capitals, small letters, digits, and a symbol.
func randomPassword() string {
	return "Yw" + randomString(14, "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") + "!7a"
}
