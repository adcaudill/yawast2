package auth

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/tokens"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// activation is what a site's confirmation email gave an account the scan
// registered: a link (and its token) or a code, and any password in it.
type activation struct {
	account string // the account's name (registered-1, ...)
	email   string
	link    string
	token   string
	code    string
	at      time.Time
	// password is a password the email carries; typed says it's the one
	// the scan typed when signing up (a password emailed back), not one
	// the site made.
	password string
	typed    bool
	// unverified says the account signed in (as unverifiedAs) before its
	// confirmation link was followed.
	unverified bool
	// invited: the email was an invitation another user had the site send.
	invited      bool
	unverifiedAs string
}

// activationsKey holds the registrations' activations, for auth.activation.
var activationsKey = engine.NewKey[[]activation]("auth.activations")

// mailPassword finds a password an email gives: one after a line's
// "password" (temporary, initial, your new...), or the typed one, if the
// email repeats it.
var mailPassword = regexp.MustCompile(`(?i)\bpass(?:word|code)\b[^:=\n]{0,30}?(?:\bis\b|[:=])\s*["'\x{201c}]?([^\s"'<>\x{201d}]{6,64})`)

// passwordIn returns the password a message carries, and whether it's the
// one the scan typed.
func passwordIn(m *inbox.Message, typed string) (string, bool) {
	text := m.Plain()
	if typed != "" && strings.Contains(text, typed) {
		return typed, true
	}
	for _, sub := range mailPassword.FindAllStringSubmatch(text, -1) {
		p := strings.TrimRight(sub[1], ".,;)")
		// A password has letters and digits or symbols; a word ("below",
		// "reset") or a URL isn't one.
		if strings.Contains(p, "://") || strings.HasPrefix(p, "//") || !strings.ContainsAny(p, "0123456789!@#$%^&*-_+=?") {
			continue
		}
		return p, false
	}
	return "", false
}

func init() { engine.Register(AccountLifecycle{}) }

const (
	ruleActivationWeak         = "auth.activation.weak-token"
	ruleActivationReusable     = "auth.activation.reusable"
	ruleActivationLoginReused  = "auth.activation.login-reusable"
	ruleInitialWeak            = "auth.initial-password.weak"
	ruleInitialReusable        = "auth.initial-password.reusable"
	rulePasswordEmailed        = "auth.password.emailed"
	ruleDeletedSession         = "auth.session.kept-after-delete"
	ruleEmailChangeNoNotice    = "auth.email-change.no-notification"
	ruleEmailChangeUnconfirmed = "auth.email-change.unconfirmed"
	ruleChangeCommon           = "auth.password-change.common-accepted"
	ruleChangeSessionsKept     = "auth.password-change.sessions-kept"
	ruleEndIneffective         = "auth.session.end-ineffective"
	ruleEndNoReauth            = "auth.session.end-without-reauth"
)

// AccountLifecycle tests an account from its start to its end, on one the
// scan registers for it (with register: and an inbox), apart from the
// scan's accounts:
//
//   - its activation (ASVS V6.4.1): the links or codes the site emailed
//     to every account the scan registered, for patterns (counters,
//     timestamps, short codes); its link opened again, in a new browser,
//     for one still accepted (or signing in again); a password the site
//     made and emailed, for its strength and for still signing in after
//     its first use; and the scan's own password emailed back to it.
//   - its password, changed on its settings page: to one of the most
//     common passwords that fits its rules (V6.2.4, V6.2.12; then to a
//     strong one again), and another session still signed in afterwards,
//     with no offer to end it (V7.4.3).
//   - its sessions (V7.5.2): from the list of its sessions on its settings
//     pages, the others ended one by one, and the other session still
//     signed in when none is left, or the list ending them without asking
//     for the password.
//   - its deletion (V7.4.2): it signs in twice, deletes the account from
//     its settings (the site's "delete my account", confirming as asked),
//     and reports the other session still signed in.
//
// The account is deleted (or left, when the site offers no deletion).
// Nobody else's account is touched.
type AccountLifecycle struct{}

func (AccountLifecycle) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.account-lifecycle",
		Name: "Account activation and deletion",
		Description: "With register: and an inbox, registers an account of its own: checks the activation links or codes " +
			"the site emails (patterns, reuse) and any password it emails, changes its email address and its password (to a " +
			"common one, then back), then deletes the account from its settings and " +
			"reports a session that stays signed in after it. Also reports an account that signs in before its address is " +
			"confirmed (at sign-up, or after the address is changed), a sign-up form that says an address is already " +
			"registered or takes it in another case as a new account, and markup typed at sign-up sent unescaped in the " +
			"site's email.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth"},
		Rules: []string{ruleActivationWeak, ruleActivationReusable, ruleActivationLoginReused, ruleInitialWeak,
			ruleInitialReusable, rulePasswordEmailed, ruleDeletedSession, ruleEmailChangeNoNotice, ruleChangeCommon,
			ruleChangeSessionsKept, ruleEndIneffective, ruleEndNoReauth, ruleSignupEnum, ruleUnverifiedLogin,
			ruleEmailChangeUnconfirmed, ruleSignupCase, ruleEmailMarkup},
	}
}

// Apart: it registers the account it tests.
func (AccountLifecycle) Apart(env *engine.Env) bool {
	return env.Settings.Auth != nil && env.Settings.Auth.Register != nil && env.Settings.Inbox != nil
}

func (AccountLifecycle) Run(ctx context.Context, env *engine.Env) error {
	cfg, in := env.Settings.Auth, env.Settings.Inbox
	if cfg == nil || cfg.Register == nil || in == nil {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	acct, problem := registerOne(ctx, env, pool, in, cfg.Register, cfg.Register.Accounts()+1)
	if problem != "" {
		env.Note("account activation and deletion not tested: registering an account of its own failed (" + problem + ")")
		reportUnverified(env, activations(env))
		reportEmailed(env, activations(env))
		testActivationTokens(env, activations(env))
		return nil
	}
	acct.Name = "registered-lifecycle"
	acts := activations(env)
	reportUnverified(env, acts)
	testSignupEnum(ctx, env, pool, cfg.Register, acct)
	testEmailMarkup(ctx, env, pool, cfg.Register)
	reportEmailed(env, acts)
	testActivationTokens(env, acts)
	var act activation
	for _, a := range acts {
		if strings.EqualFold(a.email, acct.EmailOf()) {
			act = a
		}
	}

	l := &lifecycle{env: env, pool: pool, acct: acct, act: act}
	// The second sign-in: an emailed password's second use, and the
	// session that must end with the account.
	l.other, problem = signInAccount(ctx, env, acct, signInApart)
	if problem != "" {
		env.Note("account activation and deletion: the account the scan registered for it (" + acct.EmailOf() +
			") didn't sign in a second time (" + problem + "); it remains on the site")
		return nil
	}
	l.oracle = findOracle(ctx, env, l.other)
	l.testInitialPassword()
	l.testReuse(ctx)
	if l.testEmailChange(ctx) {
		// The pages show the new address, and a site may end other
		// sessions on the change: a new session, and the page that tells
		// it signed in, before the deletion.
		if other, problem := signInAccount(ctx, env, acct, signInApart); problem == "" {
			l.other, l.oracle = other, findOracle(ctx, env, other)
		}
	}
	if l.testEndSession(ctx) {
		if other, problem := signInAccount(ctx, env, acct, signInApart); problem == "" {
			l.other, l.oracle = other, findOracle(ctx, env, other)
		}
	}
	if l.testPasswordChange(ctx) {
		if other, problem := signInAccount(ctx, env, acct, signInApart); problem == "" {
			l.other, l.oracle = other, findOracle(ctx, env, other)
		}
	}
	l.testDelete(ctx)
	return nil
}

// activations returns what the registrations' emails gave.
func activations(env *engine.Env) []activation {
	acts, _ := engine.Get(env.KB, activationsKey)
	return acts
}

type lifecycle struct {
	env     *engine.Env
	pool    *browser.Pool
	acct    *auth.Account
	act     activation
	other   *signedIn
	oracle  *oracle
	landing string // the page signing in led to
	// distrustOracle: the oracle page didn't take a new session for
	// signed in (baseline).
	distrustOracle bool
	// reveal holds, by settings page, the menu steps that showed what a
	// search found there (openSettings takes them again).
	reveal map[string]browser.MenuSteps
}

// openSettings goes to a settings page the search found, and takes the
// menu steps that showed what it found there again.
func (l *lifecycle) openSettings(ctx context.Context, tab *browser.Tab, page string) error {
	if err := tab.Navigate(ctx, page); err != nil {
		return err
	}
	if steps := l.reveal[page]; len(steps) > 0 && !tab.Replay(ctx, steps) {
		return errors.New("the menu steps that showed it weren't there again")
	}
	tab.SettleBriefly(ctx)
	return nil
}

// Menus tried on a settings page: on the landing page (the account's menu
// is there), each trigger, its menu's account items, and what opens a
// section in place; on the others, their first few menus.
const (
	landingMenus = 6
	pageMenus    = 3
	// menuPages is how many pages of a search have their menus tried.
	menuPages = 4
)

// menuWalk is where a search through menus stands: the page it's on (a
// menu item that is a link moves it), and the steps taken there.
type menuWalk struct {
	page  string
	steps browser.MenuSteps
}

// after records a step taken: on a page of its own when the step led
// there, the steps before it no longer needed.
func (w menuWalk) after(tab *browser.Tab, step string) menuWalk {
	loc, _ := browser.Evaluate[string](tab, "location.href")
	if u, err := url.Parse(loc); err == nil && loc != "" {
		u.Fragment, u.RawFragment = "", ""
		if here := u.String(); here != w.page {
			return menuWalk{page: here}
		}
	}
	return menuWalk{page: w.page, steps: append(slices.Clone(w.steps), step)}
}

// tryMenus opens page's menus, and what they show, until found says so,
// and returns where it was found: the page (one a menu's link led to, or
// page itself) and the steps taken there. deep: the menus' items too.
func (l *lifecycle) tryMenus(ctx context.Context, tab *browser.Tab, page string, found func() bool, deep bool) (menuWalk, bool) {
	limit := pageMenus
	if deep {
		limit = landingMenus
	}
	fresh := func() bool { return tab.Navigate(ctx, page) == nil }
	if !fresh() {
		return menuWalk{}, false
	}
	start := menuWalk{page: page}
	// What opens in place, without a menu (WordPress's "Set New Password").
	if w, ok := l.expand(ctx, tab, start, found); ok {
		return w, true
	}
	n := 0
	if fresh() {
		n = min(tab.MenuTriggers(), limit)
	}
	for i := range n {
		if !fresh() || tab.MenuTriggers() <= i || !tab.OpenMenu(ctx, i) {
			continue
		}
		tab.SettleBriefly(ctx)
		w := start.after(tab, strconv.Itoa(i))
		if found() {
			return w, true
		}
		items := tab.MenuItems()
		if w2, ok := l.expand(ctx, tab, w, found); ok {
			return w2, true
		}
		if !deep {
			continue
		}
		for _, it := range items {
			if !fresh() || tab.MenuTriggers() <= i || !tab.OpenMenu(ctx, i) {
				continue
			}
			tab.SettleBriefly(ctx)
			w := start.after(tab, strconv.Itoa(i))
			if !tab.ClickLabeled(ctx, it) {
				continue
			}
			tab.SettleBriefly(ctx)
			w = w.after(tab, it)
			if found() {
				return w, true
			}
			if w2, ok := l.expand(ctx, tab, w, found); ok {
				return w2, true
			}
		}
	}
	return menuWalk{}, false
}

// expand clicks, in place, what opens an account's section (a "Security"
// tab, "Edit" beside a password), two rounds at most, until found says so.
func (l *lifecycle) expand(ctx context.Context, tab *browser.Tab, w menuWalk, found func() bool) (menuWalk, bool) {
	tried := map[string]bool{}
	for range 2 {
		progressed := false
		for _, e := range tab.Expanders() {
			if tried[e] || !tab.ClickLabeled(ctx, e) {
				continue
			}
			tried[e] = true
			tab.SettleBriefly(ctx)
			w = w.after(tab, e)
			progressed = true
			if found() {
				return w, true
			}
		}
		if !progressed {
			break
		}
	}
	return menuWalk{}, false
}

// reportEmailed reports the password the scan typed when signing up,
// emailed back to it: the site keeps it where it can read it, and mail
// travels and is kept with little protection.
func reportEmailed(env *engine.Env, acts []activation) {
	for _, a := range acts {
		if a.password == "" || !a.typed {
			continue
		}
		how := "the email confirming the sign-up repeats the password typed into the sign-up form"
		if a.invited {
			how = "the email telling a new user of their account repeats the password typed into the form that made it"
		}
		env.Emit(finding.Finding{RuleID: rulePasswordEmailed, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String()}, Key: "emailed",
			Evidence: finding.Evidence{Data: map[string]string{"account": a.account, "email": a.email,
				"how": how}}})
		return
	}
}

// testActivationTokens looks for a pattern in the activation links' tokens
// (or the codes) the registrations were emailed.
func testActivationTokens(env *engine.Env, acts []activation) {
	var linkTokens, codes []string
	var tokenAt, codeAt []time.Time
	link := ""
	for _, a := range acts {
		if a.token != "" {
			linkTokens, tokenAt = append(linkTokens, a.token), append(tokenAt, a.at)
			link = a.link
		}
		if a.code != "" {
			codes, codeAt = append(codes, a.code), append(codeAt, a.at)
		}
	}
	values, at, what := linkTokens, tokenAt, "link tokens"
	if len(values) < 2 {
		values, at, what = codes, codeAt, "codes"
	}
	if len(values) < 2 {
		return
	}
	p := tokens.Analyze(values, at)
	if !guessable(p) {
		return
	}
	data := map[string]string{"pattern": p.Kind, "detail": p.Detail, "what": what, "values": strconv.Itoa(len(values)),
		"bits": strconv.FormatFloat(tokens.KeyspaceBits(values), 'f', 0, 64)}
	at0 := env.Target.String()
	if link != "" {
		data["link"] = link
	}
	env.Emit(finding.Finding{RuleID: ruleActivationWeak, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: at0}, Key: p.Kind, Evidence: finding.Evidence{Data: data}})
}

// testInitialPassword judges a password the site made and emailed: short,
// or digits alone, it's weak; signing in with it a second time (it signed
// the account in when registered, and again just now), without being made
// to change it, it doesn't expire after its first use.
func (l *lifecycle) testInitialPassword() {
	pw := l.act.password
	if pw == "" || l.act.typed || l.acct.Form == nil || l.acct.Form.Password.Value() != pw {
		return
	}
	at := finding.Location{URL: l.env.Target.String()}
	digits := strings.Trim(pw, "0123456789") == ""
	if len(pw) < 8 || digits || tokens.KeyspaceBits([]string{pw}) < 40 {
		l.env.Emit(finding.Finding{RuleID: ruleInitialWeak, Confidence: finding.ConfidenceFirm, Location: at, Key: "initial",
			Evidence: finding.Evidence{Data: map[string]string{"email": l.act.email, "length": strconv.Itoa(len(pw)),
				"how": "the password the site made and emailed is short or of digits alone"}}})
	}
	if changePage.MatchString(l.other.landing) {
		return // signing in led to changing the password
	}
	l.env.Emit(finding.Finding{RuleID: ruleInitialReusable, Confidence: finding.ConfidenceFirm, Location: at, Key: "initial",
		Evidence: finding.Evidence{Data: map[string]string{"email": l.act.email,
			"how": "the password the site made and emailed signed the account in a second time, without asking for a new one"}}})
}

// changePage is a page that sets a new password.
var changePage = regexp.MustCompile(`(?i)password|passwd|change|expired|first[-_]?login|welcome`)

// invalidWords are what a page says to a link it no longer accepts.
var invalidWords = regexp.MustCompile(`(?i)invalid|expired|no longer|not valid|isn'?t valid|already (been )?(used|confirmed|verified|activated)|has been used|not found|bad (link|token)|link (is )?(broken|incorrect)`)

// testReuse opens the account's activation link again, in a browser of
// its own, and compares the page with one for the same link with its
// token changed: a link the site still accepts after its use is reported,
// and one that signs in again too.
func (l *lifecycle) testReuse(ctx context.Context) {
	if l.act.link == "" || l.act.token == "" {
		return
	}
	open := func(link string) (string, *httpx.Session) {
		tab, err := l.pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			return "", nil
		}
		defer tab.Close()
		site := l.env.Target.Hostname()
		tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
		if tab.Navigate(ctx, link) != nil {
			return "", nil
		}
		tab.PressOnly(ctx)
		text := tab.Text(3000)
		u, _ := url.Parse(link)
		cookie, _, _ := tab.Cookies(u)
		if cookie == "" {
			return text, nil
		}
		return text, &httpx.Session{Cookie: cookie, Secrets: []string{cookie}}
	}
	real, session := open(l.act.link)
	bad, _ := open(strings.Replace(l.act.link, l.act.token, alterToken(l.act.token), 1))
	at := finding.Location{URL: l.act.link}
	what := "activation link"
	if l.act.invited {
		what = "invitation link"
	}
	if session != nil && l.oracle != nil {
		if ex, err := l.oracle.get(ctx, l.env, session); err == nil && l.oracle.isSignedIn(ex) {
			ev := ex.Evidence()
			ev.Data = map[string]string{"email": l.act.email, "checked_at": l.oracle.url,
				"how": "the " + what + ", opened again after the account was activated, signed it in"}
			l.env.Emit(finding.Finding{RuleID: ruleActivationLoginReused, Confidence: finding.ConfidenceCertain, Location: at, Evidence: ev})
			return
		}
	}
	if real == "" || bad == "" || invalidWords.MatchString(real) || !invalidWords.MatchString(bad) ||
		normalizeText(real) == normalizeText(bad) {
		return
	}
	// Once more: on a slow site the first use may not have been done when
	// its page was left (BookStack's submits itself), and this was it.
	if again, _ := open(l.act.link); again == "" || invalidWords.MatchString(again) || normalizeText(again) == normalizeText(bad) {
		return
	}
	l.env.Emit(finding.Finding{RuleID: ruleActivationReusable, Confidence: finding.ConfidenceFirm, Location: at,
		Evidence: finding.Evidence{Data: map[string]string{"email": l.act.email, "page": truncate(oneLine(real), 200),
			"refused": truncate(oneLine(bad), 200),
			"how":     "the " + what + ", opened again after the account was activated, is still accepted; the same link with its token changed is refused"}}})
}

// alterToken changes a token's last four characters, keeping its shape.
func alterToken(t string) string {
	b := []byte(t)
	for i := max(0, len(b)-4); i < len(b); i++ {
		switch c := b[i]; {
		case c >= '0' && c <= '9':
			b[i] = '0' + (c-'0'+5)%10
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

var digitRun = regexp.MustCompile(`\d+`)

func normalizeText(s string) string { return digitRun.ReplaceAllString(oneLine(s), "0") }

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// settingsPaths are tried for the control that deletes the account, after
// the page signing in leads to and the settings it links to.
var settingsPaths = []string{"/account", "/settings", "/profile", "/account/settings", "/settings/account", "/user/settings",
	"/users/edit", "/user/edit", "/profile/edit", "/account/edit", "/me", "/account/delete", "/settings/delete",
	"/account/close", "/settings/privacy", "/my-account", "/user/profile", "/settings/security", "/account/security",
	"/settings/sessions", "/account/sessions", "/accounts/sessions/", "/settings/user/security", "/my/sessions",
	"/index.php?option=com_users&view=profile&layout=edit", "/index.php/component/users/profile?layout=edit",
	"/p/profile", "/p"} // Wiki.js: its account menu's links render only when opened

// settingsLinks finds a page's links to its account's settings,
// same-origin, at most four.
const settingsLinks = `(() => { const re = /settings|my account|account|profile|preferences|edit profile/i; const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const t = ((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).trim();
    if (!re.test(t) || /log ?out|sign ?out|delete|close/i.test(t) || a.origin !== location.origin || out.includes(a.href)) continue;
    out.push(a.href); if (out.length === 4) break; }
  return JSON.stringify(out); })()`

// deleteLink is an emailed link that confirms deleting the account.
var deleteLink = regexp.MustCompile(`(?i)delet|clos|confirm|remov|cancel|deactiv`)

// maxDeletePages bounds the pages searched for the deletion control.
const maxDeletePages = 24

// settingsTabs finds a settings page's links to its other parts that may
// hold the deletion control: account, privacy, data, security, advanced,
// danger zone; same-origin, at most four.
const settingsTabs = `(() => { const re = /\baccount\b|password|sessions?\b|devices?\b|privacy|\bdata\b|security|advanced|danger|delete|close|deactivat/i; const out = [];
  if (!/setting|account|profile|preference|\/me\b|\/my\b/i.test(location.pathname)) return '[]';
  for (const a of document.querySelectorAll('a[href]')) {
    const t = ((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).replace(/\s+/g, ' ').trim();
    if (!re.test(t) || /log ?out|sign ?out|\?|#/i.test(a.getAttribute('href') || '') || a.origin !== location.origin || a.href === location.href || out.includes(a.href)) continue;
    if (!/setting|account|profile|preference|privacy|security|\/me\b|\/my\b/i.test(a.pathname)) continue;
    out.push(a.href); if (out.length === 8) break; }
  return JSON.stringify(out); })()`

// productSettings are products' account settings pages, by the generator
// their pages name.
var productSettings = []struct {
	generator *regexp.Regexp
	path      string
}{
	{regexp.MustCompile(`(?i)\bjoomla\b`), "/index.php?option=com_users&view=profile&layout=edit"},
}

// deletedWords are what a page says once the account is gone.
var deletedWords = regexp.MustCompile(`(?i)(account|profile)[^.]{0,40}(deleted|closed|removed|deactivated|cancel+ed)|goodbye|sorry to see you go|been deleted`)

// testDelete deletes the account from its settings, in a browser signed
// in as it, and reports the other session, signed in before, still signed
// in after.
func (l *lifecycle) testDelete(ctx context.Context) {
	env := l.env
	if l.oracle == nil {
		env.Note("account deletion not tested: no page tells the account the scan registered for it signed in from not; " +
			l.acct.EmailOf() + " remains on the site")
		return
	}
	tab, problem := l.signedInTab(ctx)
	if tab == nil {
		env.Note("account deletion not tested: the account the scan registered for it didn't sign in in the browser (" +
			problem + "); " + l.acct.EmailOf() + " remains on the site")
		return
	}
	defer tab.Close()
	site := env.Target.Hostname()
	// The account must sign in now, for its not signing in afterwards to
	// say it was deleted.
	if !l.baseline(ctx) {
		env.Note("account deletion not tested: the account the scan registered for it (" + l.acct.EmailOf() +
			") didn't sign in before anything was pressed")
		return
	}
	mark, _ := env.Settings.Inbox.Mark(ctx)
	page, pages := l.findSettingsPage(ctx, tab, tab.FindDeleteAccount)
	var steps []string
	if page != "" {
		steps = tab.DeleteAccount(ctx, l.acct.Password(), browser.Identity{Email: l.acct.EmailOf(), Username: l.acct.Username})
	}
	if steps == nil {
		env.Note("account deletion not tested: no control that deletes the account found on its settings pages (" +
			truncate(strings.Join(pages, ", "), 200) + "); " + l.acct.EmailOf() + " remains on the site")
		return
	}
	said := tab.Text(2000)
	env.Log.Debug("deleting the account", "page", page, "steps", strings.Join(steps, "; "), "text", truncate(oneLine(said), 400))
	gone := l.signsInNoMore(ctx)
	// A site that emails a link to confirm the deletion: follow it.
	if !gone {
		wctx, cancel := context.WithTimeout(ctx, noConfirmWait)
		m, err := env.Settings.Inbox.WaitFor(wctx, mark, l.acct.EmailOf())
		cancel()
		if err == nil {
			for _, link := range m.Links(site) {
				if deleteLink.MatchString(link + " " + m.Subject) {
					addLinkSecrets(env, link)
					if tab.Navigate(ctx, link) == nil {
						tab.PressOnly(ctx)
						tab.DeleteAccount(ctx, l.acct.Password(), browser.Identity{Email: l.acct.EmailOf(), Username: l.acct.Username})
						steps = append(steps, "emailed link")
						said = tab.Text(2000)
						gone = l.signsInNoMore(ctx)
					}
					break
				}
			}
		}
	}
	if !gone {
		env.Note("account deletion: " + page + " offered to delete the account (" + strings.Join(steps, "; ") +
			"), but it still signs in afterwards (a deletion that waits, or one that wasn't confirmed); " +
			l.acct.EmailOf() + " remains on the site")
		return
	}
	env.Note("the account the scan registered to test deletion (" + l.acct.EmailOf() + ") was deleted, from " + page)
	ex, err := l.oracle.get(ctx, env, l.other.session)
	if err != nil || !l.oracle.isSignedIn(ex) {
		return
	}
	conf := finding.ConfidenceFirm
	if deletedWords.MatchString(said) {
		conf = finding.ConfidenceCertain
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"deleted_at": page, "steps": strings.Join(steps, "; "), "checked_at": l.oracle.url,
		"how": "a session signed in before the account was deleted is still signed in after it (the account no longer signs in)"}
	env.Emit(finding.Finding{RuleID: ruleDeletedSession, Confidence: conf, Location: finding.Location{URL: page}, Evidence: ev})
}

// signInTabWaiting signs acct in, in tab, waiting out a site's stated
// limit on sign-ins once ("try again in 44 seconds").
func signInTabWaiting(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account) (*signedIn, string) {
	in, problem := signInTab(ctx, env, tab, acct)
	if m := askedWait.FindStringSubmatch(problem); m != nil {
		if d, err := time.ParseDuration(m[1]); err == nil && d <= maxSiteWait {
			if idle.Sleep(ctx, d+time.Second, "the limit on sign-ins") != nil {
				return nil, problem
			}
			in, problem = signInTab(ctx, env, tab, acct)
		}
	}
	return in, problem
}

// signInAccountWaiting signs acct in, waiting out a site's stated limit
// on sign-ins once: a refusal for signing in too often isn't a wrong
// password (Wiki.js's "wait 21s" after a few sign-ins).
func signInAccountWaiting(ctx context.Context, env *engine.Env, acct *auth.Account, how signInMode) (*signedIn, string) {
	in, problem := signInAccount(ctx, env, acct, how)
	if m := askedWait.FindStringSubmatch(problem); m != nil {
		if d, err := time.ParseDuration(m[1]); err == nil && d <= maxSiteWait {
			if idle.Sleep(ctx, d+time.Second, "the limit on sign-ins") != nil {
				return nil, problem
			}
			in, problem = signInAccount(ctx, env, acct, how)
		}
	}
	return in, problem
}

// baseline signs the account in once, before an action that should stop
// it: false if it doesn't. The oracle page must take that new session for
// signed in, to judge later sign-ins: a page with tokens of each session
// (Gitea's) learns what differs between two sessions, or is judged by its
// status; failing that (a site that ties its sessions to the browser:
// Joomla), later sign-ins are judged by the sign-in alone.
func (l *lifecycle) baseline(ctx context.Context) bool {
	in, problem := signInAccount(ctx, l.env, l.acct, signInApart)
	if problem != "" {
		return false
	}
	o := l.oracle
	if o == nil {
		return true
	}
	b, err := o.get(ctx, l.env, in.session)
	if err == nil && o.isSignedIn(b) {
		return true
	}
	if err == nil && l.other != nil {
		if a, err := o.get(ctx, l.env, l.other.session); err == nil {
			if o.in == nil {
				// What differs between two sessions' pages is learned as
				// noise, unless that makes a visitor's page match too: on
				// Flarum the only differences are the session's own, the
				// same ones that tell a visitor apart.
				learned := o.cmp.Clone().Learn(a, b)
				if n, err := o.get(ctx, l.env, nil); err == nil && !learned.Same(n, o.signedIn) {
					o.cmp = learned
				}
			}
			if c, err := o.get(ctx, l.env, in.session); err == nil && o.isSignedIn(c) {
				return true
			}
			// By status: a page that refuses a visitor, and answers both
			// sessions 200.
			if n, err := o.get(ctx, l.env, nil); err == nil && a.Response.StatusCode == http.StatusOK && b.Response.StatusCode == http.StatusOK &&
				(n.Response.StatusCode == http.StatusUnauthorized || n.Response.StatusCode == http.StatusForbidden ||
					(n.Response.StatusCode >= 300 && n.Response.StatusCode < 400) ||
					(n.Response.StatusCode == http.StatusOK && passwordInput.Match(n.Body))) {
				o.byStatus = true
				if o.isSignedIn(a) && o.isSignedIn(b) && !o.isSignedIn(n) {
					return true
				}
				o.byStatus = false
			}
		}
	}
	l.distrustOracle = true
	l.env.Log.Debug("the oracle page doesn't take a new session for signed in: judging by the sign-in alone", "oracle", o.url)
	return true
}

// signedInTab signs the account in, in a browser of its own (waiting out
// a site's stated limit on sign-ins once): the tab, with the page signing
// in led to recorded, or nil and why.
func (l *lifecycle) signedInTab(ctx context.Context) (*browser.Tab, string) {
	tab, err := l.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, "the headless browser could not start (" + err.Error() + ")"
	}
	site := l.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	in, problem := signInTabWaiting(ctx, l.env, tab, l.acct)
	if problem != "" {
		tab.Close()
		return nil, problem
	}
	l.landing = in.landing
	return tab, ""
}

// findSettingsPage looks for the account's settings page where found
// says so: the page signing in led to, the settings it links to (and
// their own tabs: "Account", "Privacy"; the control is often a page
// further, Gitea's /user/settings/account), and the usual paths. Bounded.
// It returns the page (the tab left on it), or "", and the pages tried.
// first are paths tried before the rest.
func (l *lifecycle) findSettingsPage(ctx context.Context, tab *browser.Tab, found func() bool, first ...string) (string, []string) {
	var pages []string
	for _, p := range first {
		if u, err := l.env.Target.Parse(p); err == nil {
			pages = append(pages, u.String())
		}
	}
	if l.landing != "" {
		pages = append(pages, l.landing)
		if tab.Navigate(ctx, l.landing) == nil {
			// A product whose settings page nothing links (Joomla's profile
			// editor, on a fresh site): it goes next.
			if gen, err := browser.Evaluate[string](tab, `(document.querySelector('meta[name=generator]') || {}).content || ''`); err == nil {
				for _, ps := range productSettings {
					if ps.generator.MatchString(gen) {
						if u, err := l.env.Target.Parse(ps.path); err == nil {
							pages = append(pages, u.String())
						}
					}
				}
			}
			if s, err := browser.Evaluate[string](tab, settingsLinks); err == nil {
				var links []string
				if json.Unmarshal([]byte(s), &links) == nil {
					pages = append(pages, links...)
				}
			}
		}
	}
	for _, p := range settingsPaths {
		if u, err := l.env.Target.Parse(p); err == nil {
			pages = append(pages, u.String())
		}
	}
	pages = slices.Compact(pages)
	seen := map[string]bool{}
	for i := 0; i < len(pages) && len(seen) < maxDeletePages; i++ {
		p := pages[i]
		if seen[p] || ctx.Err() != nil {
			continue
		}
		seen[p] = true
		if err := tab.Navigate(ctx, p); err != nil {
			l.env.Log.Debug("settings page not loaded", "page", p, "err", err)
			continue
		}
		if found() {
			return p, pages
		}
		// Its menus, and what they open: the account's settings in a dialog
		// (Mattermost), a row's "…" (Nextcloud's sessions), "Set New
		// Password" (WordPress).
		if len(seen) <= menuPages || accountTabWords.MatchString(p) {
			if w, ok := l.tryMenus(ctx, tab, p, found, p == l.landing); ok {
				if l.reveal == nil {
					l.reveal = map[string]browser.MenuSteps{}
				}
				l.reveal[w.page] = w.steps
				l.env.Log.Debug("settings found past menus", "from", p, "page", w.page, "steps", strings.Join(w.steps, " > "))
				return w.page, pages
			}
			if tab.Navigate(ctx, p) != nil {
				continue
			}
		}
		l.env.Log.Debug("settings page tried", "page", p)
		if s, err := browser.Evaluate[string](tab, settingsTabs); err == nil {
			var links []string
			if json.Unmarshal([]byte(s), &links) == nil {
				// The account's own tabs first (Nextcloud's settings have a
				// dozen, its Security one among the last): the bound may
				// end the search before the rest.
				slices.SortStableFunc(links, func(a, b string) int { return accountTab(a) - accountTab(b) })
				// A tab the page shows goes next, also when the usual paths
				// hold it further on (Nextcloud's /settings/user/security,
				// past the bound there).
				at := i + 1
				for _, l := range links {
					if j := slices.Index(pages, l); j >= 0 {
						if j <= i || seen[l] {
							continue
						}
						pages = slices.Delete(pages, j, j+1)
					}
					pages = slices.Insert(pages, at, l)
					at++
				}
			}
		}
	}
	return "", pages
}

// accountTabWords name a settings tab about the account itself.
var accountTabWords = regexp.MustCompile(`(?i)secur|password|account|session|device|login|delete|personal|profile|e-?mail`)

// accountTab orders settings tabs: the account's own (0) before others (1).
func accountTab(link string) int {
	if accountTabWords.MatchString(link) {
		return 0
	}
	return 1
}

// emailChangedWords are what an email telling the old address the
// account's address changed (or is about to) says.
var emailChangedWords = regexp.MustCompile(`(?i)e-?mail( address)? (has been |was |is being |will be )?(changed|updated|replaced)|` +
	`(changed|updated) (your|the) e-?mail|new e-?mail address|e-?mail (address )?change|change (of|to) your e-?mail|` +
	`security (alert|notice|notification)|account (was|has been) (updated|changed)`)

// testEmailChange changes the account's address on its settings page to
// another the inbox reads, and waits for the email telling the old
// address so (OWASP ASVS V6.3.7): none within noticeWait, when the site
// took the change (it said so, or emailed the new address), is reported.
// The account keeps whichever address it then signs in with. It reports
// whether it submitted a change.
func (l *lifecycle) testEmailChange(ctx context.Context) bool {
	env, in := l.env, l.env.Settings.Inbox
	tab, problem := l.signedInTab(ctx)
	if tab == nil {
		env.Log.Debug("email change not tested", "problem", problem)
		return false
	}
	defer tab.Close()
	old := l.acct.EmailOf()
	// The field on the page, or in the form its "Change email" control
	// opens (Flarum's dialog).
	page, _ := l.findSettingsPage(ctx, tab, func() bool {
		return tab.FindEmailField(old) || (tab.OpenEmailChange(ctx) && tab.FindEmailField(old))
	})
	if page == "" {
		env.Note("notice of an email change not tested: no field holding the account's address found on its settings pages")
		return false
	}
	addr := in.Address(strings.ToLower(randomString(10, "abcdefghijklmnopqrstuvwxyz0123456789")))
	if addr == "" {
		return false
	}
	mark, err := in.Mark(ctx)
	if err != nil || !tab.ChangeEmail(ctx, old, addr, l.acct.Password()) {
		return false
	}
	said := tab.Text(2000)
	env.Log.Debug("changed the account's address", "page", page, "to", addr, "text", truncate(oneLine(said), 300))
	toOld := func(m *inbox.Message) bool {
		return m.SentTo(old) && emailChangedWords.MatchString(m.Subject+" "+m.Plain())
	}
	// A site that changes the address once the new one confirms it
	// (WordPress emails the new address a link, and tells the old one
	// after): the link is followed, then the notice waited for.
	var toNew bool
	wctx, cancel := context.WithTimeout(ctx, noConfirmWait)
	m, werr := in.Wait(wctx, mark, func(m *inbox.Message) bool { return m.SentTo(addr) || toOld(m) })
	cancel()
	if werr != nil || !m.SentTo(addr) {
		// Nothing to the new address: does the account take it anyway?
		if l.signsInUnconfirmed(ctx, addr) {
			l.reportUnconfirmed(page, old, addr, "after the account's address was changed on its settings page, it "+
				"signed in with the new address, and no email had gone to that address to confirm it")
		}
	}
	if werr == nil && m.SentTo(addr) {
		toNew = true
		if links := m.Links(env.Target.Hostname()); len(links) > 0 {
			// Before the link: does the account already take the address?
			if l.signsInUnconfirmed(ctx, addr) {
				l.reportUnconfirmed(page, old, addr, "after the account's address was changed on its settings page, it "+
					"signed in with the new address before the link the site emailed that address was followed")
			}
			addLinkSecrets(env, links[0])
			if tab.Navigate(ctx, links[0]) == nil {
				tab.PressOnly(ctx)
				said += " " + tab.Text(1000)
				env.Log.Debug("followed the link confirming the new address", "link", links[0])
			}
		}
	}
	wctx, cancel = context.WithTimeout(ctx, noticeWait)
	_, err = in.Wait(wctx, mark, toOld)
	cancel()
	took := toNew || changeTaken.MatchString(said)
	// Which address it signs in with now. A site that asks for the new
	// address to be verified at the next sign-in (Keycloak: the address
	// changes at once, and each sign-in then emails it a link) has its
	// link followed, and the account signs in again.
	signMark, markErr := in.Mark(ctx)
	if ok := l.tryAddress(ctx, addr); ok {
		took = true
	}
	if markErr == nil {
		wctx, cancel := context.WithTimeout(ctx, noConfirmWait)
		m, werr := in.WaitFor(wctx, signMark, addr)
		cancel()
		if werr == nil {
			if links := m.Links(env.Target.Hostname()); len(links) > 0 {
				addLinkSecrets(env, links[0])
				if vt, err := l.pool.NewIsolatedTab(ctx, nil); err == nil {
					site := env.Target.Hostname()
					vt.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
					if vt.Navigate(ctx, links[0]) == nil {
						vt.PressOnly(ctx)
						env.Log.Debug("followed the link verifying the new address at sign-in", "link", links[0])
						if l.tryAddress(ctx, addr) {
							took = true
						}
					}
					vt.Close()
				}
			}
		}
	}
	switch {
	case err == nil:
		env.Log.Debug("the old address was told of the change", "email", old)
	case ctx.Err() != nil || !took:
		env.Note("notice of an email change not tested: changing the account's address at " + page + " didn't seem to take")
	default:
		env.Emit(finding.Finding{RuleID: ruleEmailChangeNoNotice, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: page}, Evidence: finding.Evidence{Data: map[string]string{"old": old, "new": addr,
				"waited": noticeWait.String(),
				"how":    "after the account's address was changed on its settings page, no email told the old address"}}})
	}
	return true
}

// signsInUnconfirmed reports whether the account signs in (for real: a
// page shows it signed in, and nothing asks for the address to be
// confirmed) with addr in place of its address, once.
func (l *lifecycle) signsInUnconfirmed(ctx context.Context, addr string) bool {
	if l.acct.Form == nil {
		return false
	}
	trial := *l.acct
	form := *l.acct.Form
	form.User = addr
	trial.Form = &form
	trial.Email = addr
	in, problem := signInAccount(signInOnce(ctx), l.env, &trial, signInApart)
	return problem == "" && reallyIn(ctx, l.env, in)
}

func (l *lifecycle) reportUnconfirmed(page, old, addr, how string) {
	l.env.Emit(finding.Finding{RuleID: ruleEmailChangeUnconfirmed, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: page}, Evidence: finding.Evidence{Data: map[string]string{"old": old, "new": addr, "how": how}}})
}

// changeTaken is what a settings page says once it took a change.
var changeTaken = regexp.MustCompile(`(?i)\b(saved|updated|success(fully)?|changes? (were |have been )?saved|confirm(ation)? (email|link)|verify your (new )?e-?mail|check your (new )?e-?mail|sent (a|an) (link|email))\b`)

// tryAddress signs in with the new address: if that works, the account
// keeps it (its user name, when that's the address, too).
func (l *lifecycle) tryAddress(ctx context.Context, addr string) bool {
	if l.acct.Form == nil {
		return false
	}
	trial := *l.acct
	form := *l.acct.Form
	if strings.EqualFold(form.User, l.acct.EmailOf()) {
		form.User = addr
	}
	trial.Form, trial.Email = &form, addr
	if _, problem := signInAccount(signInOnce(ctx), l.env, &trial, signInApart); problem != "" {
		return false
	}
	l.acct.Form, l.acct.Email = &form, addr
	return true
}

// signsInNoMore says the account's password no longer signs in, twice
// (each a single attempt): deleted, or disabled. A sign-in that seems to
// work but whose session the oracle page doesn't take for signed in
// (Gitea's "Sign-in prohibited" page, with no password input) counts as
// none.
func (l *lifecycle) signsInNoMore(ctx context.Context) bool {
	for range 2 {
		in, problem := signInAccount(signInOnce(ctx), l.env, l.acct, signInApart)
		if problem != "" {
			continue
		}
		if l.oracle == nil || l.distrustOracle {
			return false
		}
		if ex, err := l.oracle.get(ctx, l.env, in.session); err == nil && l.oracle.isSignedIn(ex) {
			return false
		}
	}
	return true
}
