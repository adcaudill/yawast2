package auth

import (
	"context"
	"encoding/json"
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
	"github.com/adcaudill/yawast2/internal/inbox"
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
		if strings.Contains(p, "://") || !strings.ContainsAny(p, "0123456789!@#$%^&*-_+=?") {
			continue
		}
		return p, false
	}
	return "", false
}

func init() { engine.Register(AccountLifecycle{}) }

const (
	ruleActivationWeak        = "auth.activation.weak-token"
	ruleActivationReusable    = "auth.activation.reusable"
	ruleActivationLoginReused = "auth.activation.login-reusable"
	ruleInitialWeak           = "auth.initial-password.weak"
	ruleInitialReusable       = "auth.initial-password.reusable"
	rulePasswordEmailed       = "auth.password.emailed"
	ruleDeletedSession        = "auth.session.kept-after-delete"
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
			"the site emails (patterns, reuse) and any password it emails, then deletes the account from its settings and " +
			"reports a session that stays signed in after it.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth"},
		Rules: []string{ruleActivationWeak, ruleActivationReusable, ruleActivationLoginReused, ruleInitialWeak,
			ruleInitialReusable, rulePasswordEmailed, ruleDeletedSession},
	}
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
		reportEmailed(env, activations(env))
		testActivationTokens(env, activations(env))
		return nil
	}
	acct.Name = "registered-lifecycle"
	acts := activations(env)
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
	l.testDelete(ctx)
	return nil
}

// activations returns what the registrations' emails gave.
func activations(env *engine.Env) []activation {
	acts, _ := engine.Get(env.KB, activationsKey)
	return acts
}

type lifecycle struct {
	env    *engine.Env
	pool   *browser.Pool
	acct   *auth.Account
	act    activation
	other  *signedIn
	oracle *oracle
}

// reportEmailed reports the password the scan typed when signing up,
// emailed back to it: the site keeps it where it can read it, and mail
// travels and is kept with little protection.
func reportEmailed(env *engine.Env, acts []activation) {
	for _, a := range acts {
		if a.password == "" || !a.typed {
			continue
		}
		env.Emit(finding.Finding{RuleID: rulePasswordEmailed, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String()}, Key: "emailed",
			Evidence: finding.Evidence{Data: map[string]string{"account": a.account, "email": a.email,
				"how": "the email confirming the sign-up repeats the password typed into the sign-up form"}}})
		return
	}
}

// testActivationTokens looks for a pattern in the activation links' tokens
// (or the codes) the registrations were emailed.
func testActivationTokens(env *engine.Env, acts []activation) {
	var tokens, codes []string
	var tokenAt, codeAt []time.Time
	link := ""
	for _, a := range acts {
		if a.token != "" {
			tokens, tokenAt = append(tokens, a.token), append(tokenAt, a.at)
			link = a.link
		}
		if a.code != "" {
			codes, codeAt = append(codes, a.code), append(codeAt, a.at)
		}
	}
	values, at, what := tokens, tokenAt, "link tokens"
	if len(values) < 2 {
		values, at, what = codes, codeAt, "codes"
	}
	if len(values) < 2 {
		return
	}
	p := analyzeTokens(values, at)
	// Under 128 bits is a session token's bar; random activation tokens
	// of fewer (WordPress's 20 characters, about 119) are not weak.
	if p.kind == "" || p.kind == "under-128" {
		return
	}
	data := map[string]string{"pattern": p.kind, "detail": p.detail, "what": what, "values": strconv.Itoa(len(values)),
		"bits": strconv.FormatFloat(keyspaceBits(values), 'f', 0, 64)}
	at0 := env.Target.String()
	if link != "" {
		data["link"] = link
	}
	env.Emit(finding.Finding{RuleID: ruleActivationWeak, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: at0}, Key: p.kind, Evidence: finding.Evidence{Data: data}})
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
	if len(pw) < 8 || digits || keyspaceBits([]string{pw}) < 40 {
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
	if session != nil && l.oracle != nil {
		if ex, err := l.oracle.get(ctx, l.env, session); err == nil && l.oracle.isSignedIn(ex) {
			ev := ex.Evidence()
			ev.Data = map[string]string{"email": l.act.email, "checked_at": l.oracle.url,
				"how": "the activation link, opened again after the account was activated, signed it in"}
			l.env.Emit(finding.Finding{RuleID: ruleActivationLoginReused, Confidence: finding.ConfidenceCertain, Location: at, Evidence: ev})
			return
		}
	}
	if real == "" || bad == "" || invalidWords.MatchString(real) || !invalidWords.MatchString(bad) ||
		normalizeText(real) == normalizeText(bad) {
		return
	}
	l.env.Emit(finding.Finding{RuleID: ruleActivationReusable, Confidence: finding.ConfidenceFirm, Location: at,
		Evidence: finding.Evidence{Data: map[string]string{"email": l.act.email, "page": truncate(oneLine(real), 200),
			"refused": truncate(oneLine(bad), 200),
			"how":     "the activation link, opened again after the account was activated, is still accepted; the same link with its token changed is refused"}}})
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
	"/account/close", "/settings/privacy", "/my-account", "/user/profile"}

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
const settingsTabs = `(() => { const re = /\baccount\b|privacy|\bdata\b|security|advanced|danger|delete|close|deactivat/i; const out = [];
  if (!/setting|account|profile|preference|\/me\b|\/my\b/i.test(location.pathname)) return '[]';
  for (const a of document.querySelectorAll('a[href]')) {
    const t = ((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '') + ' ' + a.getAttribute('href')).replace(/\s+/g, ' ').trim();
    if (!re.test(t) || /log ?out|sign ?out|\?|#/i.test(a.getAttribute('href') || '') || a.origin !== location.origin || a.href === location.href || out.includes(a.href)) continue;
    if (!/setting|account|profile|preference|privacy|security|\/me\b|\/my\b/i.test(a.pathname)) continue;
    out.push(a.href); if (out.length === 4) break; }
  return JSON.stringify(out); })()`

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
	tab, err := l.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	in, problem := signInTab(ctx, env, tab, l.acct)
	// A site that limits sign-ins, and says for how long: once more after.
	if m := askedWait.FindStringSubmatch(problem); m != nil {
		if d, err := time.ParseDuration(m[1]); err == nil && d <= maxSiteWait {
			select {
			case <-ctx.Done():
			case <-time.After(d + time.Second):
			}
			in, problem = signInTab(ctx, env, tab, l.acct)
		}
	}
	if problem != "" {
		env.Note("account deletion not tested: the account the scan registered for it didn't sign in in the browser (" +
			problem + "); " + l.acct.EmailOf() + " remains on the site")
		return
	}
	var pages []string
	if in.landing != "" {
		pages = append(pages, in.landing)
	}
	if s, err := browser.Evaluate[string](tab, settingsLinks); err == nil {
		var links []string
		if json.Unmarshal([]byte(s), &links) == nil {
			pages = append(pages, links...)
		}
	}
	for _, p := range settingsPaths {
		if u, err := env.Target.Parse(p); err == nil {
			pages = append(pages, u.String())
		}
	}
	pages = slices.Compact(pages)
	mark, _ := env.Settings.Inbox.Mark(ctx)
	var steps []string
	page, seen := "", map[string]bool{}
	// A settings page's own tabs ("Account", "Privacy"): the control is
	// often a page further (Gitea's /user/settings/account). Bounded.
	for i := 0; i < len(pages) && len(seen) < maxDeletePages; i++ {
		p := pages[i]
		if seen[p] || ctx.Err() != nil {
			continue
		}
		seen[p] = true
		if tab.Navigate(ctx, p) != nil {
			continue
		}
		if !tab.FindDeleteAccount() {
			if s, err := browser.Evaluate[string](tab, settingsTabs); err == nil {
				var links []string
				if json.Unmarshal([]byte(s), &links) == nil {
					for _, l := range links {
						if !slices.Contains(pages, l) {
							pages = slices.Insert(pages, i+1, l)
						}
					}
				}
			}
			continue
		}
		page = p
		steps = tab.DeleteAccount(ctx, l.acct.Password(), browser.Identity{Email: l.acct.EmailOf(), Username: l.acct.Username})
		break
	}
	if steps == nil {
		env.Note("account deletion not tested: no control that deletes the account found on its settings pages (" +
			truncate(strings.Join(slices.Compact(pages), ", "), 200) + "); " + l.acct.EmailOf() + " remains on the site")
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
		if l.oracle == nil {
			return false
		}
		if ex, err := l.oracle.get(ctx, l.env, in.session); err == nil && l.oracle.isSignedIn(ex) {
			return false
		}
	}
	return true
}
