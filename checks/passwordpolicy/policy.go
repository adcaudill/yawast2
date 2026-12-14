// Package passwordpolicy finds password rules that NIST SP 800-63B
// Revision 4 forbids or advises against, on registration and password
// change forms.
package passwordpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	ruleMinSingle = "auth.password-policy.min-length-single-factor"
	ruleMinPCI    = "auth.password-policy.pci-min-length"
	ruleManagers  = "auth.password-policy.password-managers"
	ruleKBA       = "auth.password-policy.kba"
)

// Budgets.
var (
	maxPages = 8
	maxForms = 6
)

// Check finds registration and password change forms (crawled, and at the
// usual paths) and works out their password rules by trying passwords in
// the headless browser: 20 characters of every type (which every rule
// takes, twice, or the form can't be judged), lowercase letters alone and
// with each other type, digits alone, lengths from 4 to 64, a space, and a
// non-ASCII letter. Each is typed key by key (so a maxlength cuts it) and
// the form submitted:
//
//   - in the page: every request but GETs is held in the browser, so
//     nothing is sent; a password the page submits is one it takes;
//   - by the server (registration forms, at --level intrusive): the form
//     is sent, with an account name that exists (--username, --login-user)
//     or an email address that isn't one, so no account can be made; a
//     password is refused when the page that comes back has a message
//     about it that the one for a strong password didn't. If the strong
//     password's page has no form, the server stage stops (an account may
//     have been made).
//
// Password changes are only tested in the page: sending one could change
// the account's password. Rules found: composition (character types
// required), a minimum under 8 characters, or under 15 (when a password
// is the only factor), a maximum under 64 or a field that cuts passwords
// short, spaces or Unicode refused, paste blocked on the password field
// (autocomplete="off" isn't reported: browsers fill password fields
// anyway), and security questions or password hints.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.password-policy",
		Name: "Password rules (NIST SP 800-63B)",
		Description: "Tries passwords on registration and password change forms in the headless browser (and, for " +
			"registration at --level intrusive, on the server, without making an account) and reports rules NIST SP " +
			"800-63B-4 forbids: composition rules, short minimum or maximum lengths, refused characters, blocked paste, " +
			"and security questions.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Submits the registration form, with one field spoiled so no account is made, to see which passwords the server itself refuses."}},
		Tags:          []string{"auth", "browser", "passwords"},
		Rules: []string{ruleComposition, ruleCommon, ruleMinLength, ruleMinSingle, ruleMinPCI, ruleMaxLength, ruleCharacters, ruleManagers,
			ruleKBA},
	}
}

var registerPaths = []string{"/register", "/signup", "/sign-up", "/join", "/users/sign_up", "/user/sign_up", "/user/register",
	"/account/register", "/accounts/signup/", "/accounts/register/", "/auth/register", "/registration", "/register.php",
	"/signup.php", "/wp-login.php?action=register", "/Identity/Account/Register", "/Account/Register",
	"/customer/account/create/", "/index.php?option=com_users&view=registration", "/login/signup.php", "/ucp.php?mode=register"}

var changePaths = []string{"/account/password", "/settings/password", "/user/settings/account", "/users/edit",
	"/accounts/password/change/", "/password/change", "/profile/password", "/user/password", "/-/profile/password/edit",
	"/Identity/Account/Manage/ChangePassword", "/Manage/ChangePassword", "/user/preferences.php"}

// candidatePages are the target, crawled pages with password forms (two
// password fields first), and the usual registration (and, signed in, password
// change) paths that answer with a page mentioning a password.
func candidatePages(ctx context.Context, env *engine.Env) []string {
	var two, one []string
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Page == nil {
			continue
		}
		n := 0
		for _, fld := range f.Form.Fields {
			if fld.Type == "password" {
				n++
			}
		}
		switch {
		case n >= 2:
			two = append(two, f.Page.String())
		case n == 1:
			one = append(one, f.Page.String())
		}
	}
	paths := registerPaths
	if _, ok := engine.Get(env.KB, facts.Session); ok {
		paths = append(append([]string{}, changePaths...), paths...)
	}
	var guessed []string
	for _, p := range paths {
		if ctx.Err() != nil || len(guessed) >= maxPages {
			break
		}
		u, err := env.Target.Parse(p)
		if err != nil {
			continue
		}
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(ex.Body)), "password") {
			continue
		}
		guessed = append(guessed, ex.Request.URL.String())
	}
	var out []string
	for _, u := range append(append(append([]string{env.Target.String()}, two...), guessed...), one...) {
		if !slices.Contains(out, u) && len(out) < maxPages {
			out = append(out, u)
		}
	}
	return out
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("testing password rules needs Chrome or Chromium (set --browser)")
		return nil
	}
	// The forms, page by page; then tested, several at once.
	type job struct {
		entry, page string
		f           form
		role        string
		pw, confirm *field
	}
	var jobs []job
	for _, page := range candidatePages(ctx, env) {
		if ctx.Err() != nil || len(jobs) >= maxForms {
			break
		}
		tab, err := pool.NewTab(ctx, nil)
		if err != nil {
			return nil
		}
		var forms []form
		entry := page
		if tab.Navigate(ctx, page) == nil {
			forms = pageForms(tab)
			if !hasRole(forms, page) {
				// A sign-in page: its registration link (often tied to the
				// sign-in session, so followed in the browser).
				if next, ok := followRegister(ctx, tab); ok {
					page, forms = next, pageForms(tab)
				}
			} else if loc, err := browser.Evaluate[string](tab, "location.href"); err == nil && loc != "" {
				page, entry = loc, loc // after redirects
			}
		}
		tab.Close()
		for _, f := range forms {
			if role, pw, confirm := f.role(page); role != "" && len(jobs) < maxForms {
				jobs = append(jobs, job{entry, page, f, role, pw, confirm})
			}
		}
	}
	sem := make(chan struct{}, formWorkers)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			testForm(ctx, env, pool, j.entry, j.page, j.f, j.role, j.pw, j.confirm)
		}()
	}
	wg.Wait()
	return nil
}

// stage results.
type result struct {
	p  policy
	ok bool
}

func testForm(ctx context.Context, env *engine.Env, pool *browser.Pool, entry, page string, f form, role string, pw, confirm *field) {
	at := finding.Location{URL: page, Method: map[bool]string{true: f.Method, false: "POST"}[f.Method != ""], Parameter: pw.Name}
	base := map[string]string{"form": role, "enforced_by": "the page"}

	// What the fields themselves say.
	for _, x := range []*field{pw, confirm} {
		if x == nil {
			continue
		}
		if x.PasteBlocked {
			emit(env, ruleManagers, at, "paste", base, "pasting into the password field is blocked (the paste event is canceled)",
				"Verifiers SHOULD permit claimants to use the \"paste\" function when entering a password")
			break
		}
	}
	for _, x := range f.Fields {
		switch d := x.Label + " " + x.Name; {
		case kbaField.MatchString(d):
			emit(env, ruleKBA, at, "security question", base, fmt.Sprintf("the form asks for a security question or answer (%q)", fieldName(x)),
				"Verifiers and CSPs SHALL NOT prompt subscribers to use knowledge-based authentication (KBA) or security questions when choosing passwords.")
		case hintField.MatchString(d) && !x.isPassword():
			emit(env, ruleKBA, at, "hint", base, fmt.Sprintf("the form asks for a password hint (%q)", fieldName(x)),
				"Verifiers and CSPs SHALL NOT permit the subscriber to store a hint that is accessible to an unauthenticated claimant.")
		}
	}
	if f.Captcha {
		env.Note(fmt.Sprintf("the %s form at %s has a CAPTCHA: its password rules weren't tested", role, page))
		return
	}

	// In the page (every request but GETs held) and by the server
	// (registration only, sent so that no account is made), at once.
	var server result
	var fl filler
	serverDone := make(chan struct{})
	switch {
	case role != roleRegister || !env.Allows(engine.Intrusive):
		close(serverDone)
	default:
		var ok bool
		if fl, ok = spoiler(env, f); !ok {
			env.Note(fmt.Sprintf("the registration form at %s has no field yawast can use to keep an account from being "+
				"made: the server's password rules weren't tested", page))
			close(serverDone)
			break
		}
		go func() {
			defer close(serverDone)
			server = stage(ctx, pool, entry, page, f.Index, fl, false)
		}()
	}
	client := stage(ctx, pool, page, page, f.Index, filler{email: "yw" + letters(10) + "@example.com", username: "yw" + letters(9)}, true)
	<-serverDone
	if !client.ok {
		env.Note(fmt.Sprintf("the %s form at %s didn't submit a strong password in the browser (another field refused, or a "+
			"step yawast can't take): its password rules weren't tested there", role, page))
	}
	if !server.ok && server.p.refused != nil && server.p.refused["made"] != "" {
		env.Note(fmt.Sprintf("registering at %s with a strong password didn't come back to the form: an account (%s, %s) "+
			"may have been made, and yawast stopped there", page, fl.username, fl.email))
	}
	report(env, at, base, role, client, server)
}

// spoiler fills a registration form so the server refuses to make the
// account: an email address that isn't one (with an account name that
// exists, when one is known, as well), or, where the form has no email
// field, an account name that exists.
func spoiler(env *engine.Env, f form) (filler, bool) {
	var known []string
	known = append(known, env.Settings.Usernames...)
	if u := env.Settings.Auth.Primary().User(); u != "" {
		known = append(known, u)
	}
	if u, ok := engine.Get(env.KB, facts.Usernames); ok {
		known = append(known, u...)
	}
	hasUser, hasEmail := false, false
	for _, x := range f.Fields {
		d := x.describe()
		switch {
		case x.Type == "email" || reEmail.MatchString(d):
			hasEmail = true
		case reUsername.MatchString(d):
			hasUser = true
		}
	}
	fl := filler{email: "yw" + letters(10) + "@example.com", username: "yw" + letters(9)}
	knownUser := false
	for _, k := range known {
		if hasUser && !strings.Contains(k, "@") {
			fl.username, knownUser = k, true
			break
		}
	}
	switch {
	case hasEmail:
		fl.email, fl.loosen = "yw"+letters(10)+".not-an-email", true
		return fl, true
	case knownUser:
		return fl, true
	}
	return fl, false
}

// rateLimited recognizes a server's answer to too many requests.
var rateLimitedText = regexp.MustCompile(`(?i)too many (?:requests|attempts)|rate.?limit|\b429\b|429\.html`)

func rateLimited(lines []string) bool {
	for _, l := range lines {
		if rateLimitedText.MatchString(l) {
			return true
		}
	}
	return false
}

// Rate limits: how long to wait, and how often.
var (
	rateWait    = 15 * time.Second
	rateRetries = 4
)

// Parallelism.
var (
	formWorkers = 3 // forms tested at once
	pageWorkers = 3 // tabs trying passwords in the page at once (nothing is sent)
)

// A worker is a tab trying passwords, with what it sends captured.
type worker struct {
	tab *browser.Tab
	tap *browser.Tap
	// armed: the form is submitted, so a navigation is its answer
	// (held in the page stage).
	armed *atomic.Bool
}

// stage works out the form's rules, in the page (hold: every request but
// GETs held, several tabs at once) or by the server (one tab: a
// registration tied to a session can't be sent from several at once, and
// the server sees one at a time).
func stage(ctx context.Context, pool *browser.Pool, entry, page string, index int, fl filler, hold bool) result {
	n := 1
	if hold {
		n = pageWorkers
	}
	newTab := pool.NewTab
	if !hold {
		// The server stage sends the form: in a browser context of its own,
		// so the page stage's tabs, loading the same page, can't replace
		// its session (and the CSRF token in its form) as it does.
		newTab = pool.NewIsolatedTab
	}
	var ws []worker
	defer func() {
		for _, w := range ws {
			w.tap.Stop()
			w.tab.Close()
		}
	}()
	for range n {
		tab, err := newTab(ctx, nil)
		if err != nil {
			break
		}
		tab.SetQuiet(quiet)
		armed := &atomic.Bool{}
		tap, err := tab.StartTap(func(o browser.Outbound) bool {
			if !hold {
				return false
			}
			// Once the form is submitted, a navigation is its answer even
			// as a GET: a form with method="get" sends the password in the
			// URL (DVWA's password change).
			return (o.Method != "GET" && o.Method != "HEAD" && o.Method != "OPTIONS") || (armed.Load() && o.Type == "Document")
		})
		if err != nil {
			tab.Close()
			break
		}
		ws = append(ws, worker{tab, tap, armed})
	}
	if len(ws) == 0 {
		return result{}
	}
	// run tries the passwords, each on the next free worker.
	run := func(pws []string, fn func(w worker, pw string) answer) []answer {
		out := make([]answer, len(pws))
		jobs := make(chan int)
		var wg sync.WaitGroup
		for _, w := range ws {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					out[i] = fn(w, pws[i])
				}
			}()
		}
		for i := range pws {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		return out
	}

	var fn func(w worker, pw string) answer
	if hold {
		fn = func(w worker, pw string) answer {
			a, ok := try(ctx, w, page, index, fl, pw, true, submitWait)
			if ok && !a.submitted && !a.checked {
				// Not sent, after a wait (not refused by the browser's own
				// checks): once more, waiting longer, as a busy page can be
				// slow to send.
				a, ok = try(ctx, w, page, index, fl, pw, true, 2*submitWait)
			}
			if !ok {
				return answer{}
			}
			msg := strings.Join(newLines(a.after, [][]string{a.before}, pw), " ")
			return answer{verdict{accepted: a.submitted, message: msg, kept: a.kept}, true}
		}
	} else {
		// A registration page reached by a link tied to the sign-in session
		// (Keycloak): followed again, for a session of this context's own.
		if entry != page {
			if ws[0].tab.Navigate(ctx, entry) != nil {
				return result{}
			}
			next, ok := followRegister(ctx, ws[0].tab)
			if !ok {
				return result{}
			}
			page = next
		}
		// Two strong passwords: the page the server sends back for a
		// password it takes (the spoiler's refusal), which must still have
		// the form.
		// send sends the form, waiting out the server's rate limit (as
		// allauth's 20 registrations a minute): a refusal that isn't about
		// the password.
		send := func(w worker, pw string) (attempt, bool) {
			for range rateRetries {
				a, ok := try(ctx, w, page, index, fl, pw, false, 2*submitWait)
				if !ok || !a.submitted || !rateLimited(a.after) {
					return a, ok
				}
				select {
				case <-ctx.Done():
					return a, false
				case <-time.After(rateWait):
				}
			}
			return attempt{}, false
		}
		var baselines [][]string
		for range 2 {
			a, ok := send(ws[0], strong(20))
			if !ok || !a.submitted {
				return result{}
			}
			if !a.formAfter {
				return result{p: policy{refused: map[string]string{"made": "yes"}}}
			}
			baselines = append(baselines, a.after)
		}
		fn = func(w worker, pw string) answer {
			a, ok := send(w, pw)
			if !ok || !a.submitted {
				return answer{} // refused in the page (the server never saw it), or rate limited
			}
			nl := newLines(a.after, baselines, pw, fl.email, fl.username)
			return answer{verdict{accepted: len(nl) == 0, message: strings.Join(nl, " "), kept: a.kept}, true}
		}
	}
	p, ok := derive(func(pws []string) []answer { return run(pws, fn) }, len(ws))
	return result{p: p, ok: ok}
}

// emit reports a rule.
func emit(env *engine.Env, rule string, at finding.Location, key string, base map[string]string, shown, nist string) {
	data := map[string]string{}
	for k, v := range base {
		data[k] = v
	}
	data["shown"] = shown
	if rule == ruleMinPCI {
		data["pci"] = "PCI DSS v4.0.1, 8.3.6: \"" + nist + "\""
	} else {
		data["nist"] = "NIST SP 800-63B-4, 3.1.1.2: \"" + nist + "\""
	}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: at, Key: key,
		Evidence: finding.Evidence{Data: data}})
}

// by says who enforced a rule.
func by(client, server, serverRan bool, role string) string {
	switch {
	case client && server:
		return "the page and the server"
	case server:
		return "the server"
	case role == roleChange:
		return "the page (a password change isn't sent to the server: it could change the account's password)"
	case serverRan:
		return "the page (the server never saw what the page refused)"
	}
	return "the page (the server's rules are tested at --level intrusive)"
}

// report emits the rules the stages found.
func report(env *engine.Env, at finding.Location, base map[string]string, role string, client, server result) {
	c, s := client.p, server.p
	if !client.ok {
		c = policy{}
	}
	if !server.ok {
		s = policy{}
	}
	evidence := func(rule string) (string, string) {
		for _, p := range []policy{c, s} {
			if pw, ok := p.refused[rule]; ok {
				return describe(pw), p.messages[rule]
			}
		}
		return "", ""
	}
	add := func(rule, key, shown, nist string, inClient, inServer bool, extra map[string]string) {
		data := map[string]string{}
		for k, v := range base {
			data[k] = v
		}
		data["enforced_by"] = by(inClient, inServer, server.ok, role)
		if rule == ruleMinLength || rule == ruleMinSingle || rule == ruleMinPCI || rule == ruleCommon { // a password taken, not refused
			data["taken_by"] = data["enforced_by"]
			delete(data, "enforced_by")
		}
		for k, v := range extra {
			data[k] = v
		}
		if refused, msg := evidence(rule); refused != "" {
			data["refused"] = refused
			if msg != "" {
				data["message"] = msg
			}
		}
		emit(env, rule, at, key, data, shown, nist)
	}

	// Composition.
	compo := func(p policy) string {
		switch {
		case len(p.required) > 0:
			return "requires " + joinAnd(p.required)
		case p.atLeast > 0:
			return fmt.Sprintf("requires at least %d types of characters (lowercase, uppercase, digits, symbols)", p.atLeast)
		case p.notNumeric:
			return "refuses a password of digits only"
		}
		return ""
	}
	if cc, sc := compo(c), compo(s); cc != "" || sc != "" {
		shown := cc
		if shown == "" {
			shown = sc
		}
		add(ruleComposition, "composition", "the form "+shown,
			"Verifiers and CSPs SHALL NOT impose other composition rules (e.g., requiring mixtures of different character types) for passwords.",
			cc != "", sc != "", nil)
	}

	// Minimum length: the larger of the two (each refuses what's shorter).
	// A page that refused nothing short says nothing about the server.
	if _, refused := c.refused[ruleMinLength]; !refused || c.minLen <= 4 {
		c.minLen = 0
	}
	minimum := max(c.minLen, s.minLen)
	switch {
	case minimum > 0 && minimum < 8:
		shown := fmt.Sprintf("the form takes passwords of %d characters", minimum)
		if minimum == 4 {
			shown = "the form takes passwords of 4 characters (shorter weren't tried)"
		}
		add(ruleMinLength, "min-length", shown,
			"Verifiers and CSPs MAY allow passwords that are only used as part of multi-factor authentication processes to be shorter but SHALL require them to be a minimum of eight characters in length.",
			c.minLen == minimum, s.minLen == minimum, map[string]string{"minimum": itoa(minimum)})
	case minimum >= 8 && minimum < 15:
		add(ruleMinSingle, "min-length", fmt.Sprintf("the form takes passwords of %d characters", minimum),
			"Verifiers and CSPs SHALL require passwords that are used as a single-factor authentication mechanism to be a minimum of 15 characters in length.",
			c.minLen == minimum, s.minLen == minimum, map[string]string{"minimum": itoa(minimum)})
	}
	// PCI DSS draws its line at 12 (and NIST's under 8 covers it below).
	if minimum >= 8 && minimum < 12 {
		add(ruleMinPCI, "min-length", fmt.Sprintf("the form takes passwords of %d characters", minimum),
			"A minimum length of 12 characters (or IF the system does not support 12 characters, a minimum length of eight characters).",
			c.minLen == minimum, s.minLen == minimum, map[string]string{"minimum": itoa(minimum)})
	}

	// Maximum length.
	maxShown := ""
	switch {
	case c.truncated > 0:
		maxShown = fmt.Sprintf("the password field keeps only %d characters (maxlength): longer passwords are cut short as they're typed", c.truncated)
	case c.maxLen > 0 || s.maxLen > 0:
		m := c.maxLen
		if m == 0 || (s.maxLen > 0 && s.maxLen < m) {
			m = s.maxLen
		}
		maxShown = fmt.Sprintf("the form refuses passwords longer than %d characters", m)
	}
	if maxShown != "" {
		var extra map[string]string
		if c.truncated > 0 {
			extra = map[string]string{"enforced_by": "the page (the field's maxlength)"}
		}
		add(ruleMaxLength, "max-length", maxShown, "Verifiers and CSPs SHOULD permit a maximum password length of at least 64 characters.",
			c.truncated > 0 || c.maxLen > 0, s.maxLen > 0, extra)
	}

	// A common password the server took: blocklists are the server's (a
	// page's own taking one says nothing), so only its verdict counts.
	if server.ok && s.common != "" {
		add(ruleCommon, "common", fmt.Sprintf("the server took %q, one of the most common passwords in breaches", s.common),
			"If the chosen password is found on the blocklist, the CSP or verifier [...] SHALL require the subscriber to select a different password.",
			false, true, map[string]string{"password": s.common})
	}

	// Characters.
	var refusedChars []string
	if c.noSpaces || s.noSpaces {
		refusedChars = append(refusedChars, "a space")
	}
	if c.noUnicode || s.noUnicode {
		refusedChars = append(refusedChars, "a non-ASCII letter (é)")
	}
	if len(refusedChars) > 0 {
		add(ruleCharacters, "characters", "the form refuses a password with "+joinAnd(refusedChars),
			"Verifiers and CSPs SHOULD accept all printing ASCII [RFC20] characters and the space character in passwords. Verifiers and CSPs SHOULD accept Unicode [ISO/ISC 10646] characters in passwords.",
			c.noSpaces || c.noUnicode, s.noSpaces || s.noUnicode, nil)
	}
}

func joinAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	case 2:
		return xs[0] + " and " + xs[1]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + ", and " + xs[len(xs)-1]
}

func hasRole(forms []form, page string) bool {
	for _, f := range forms {
		if r, _, _ := f.role(page); r != "" {
			return true
		}
	}
	return false
}

// registerLinksJS finds the page's links to a registration page.
const registerLinksJS = `JSON.stringify(Array.from(document.querySelectorAll('a[href]')).filter((a) =>
  a.origin === location.origin && /sign[\s_-]?up|register|create (?:an |your |new )?account|join now|new user/i.test(a.textContent + ' ' + (a.getAttribute('aria-label') || '')))
  .map((a) => a.href).slice(0, 3))`

// followRegister follows a registration link, returning the page it led
// to when that has a registration form.
func followRegister(ctx context.Context, tab *browser.Tab) (string, bool) {
	raw, err := browser.Evaluate[string](tab, registerLinksJS)
	if err != nil {
		return "", false
	}
	var links []string
	if json.Unmarshal([]byte(raw), &links) != nil {
		return "", false
	}
	for _, l := range links {
		if tab.Navigate(ctx, l) != nil {
			continue
		}
		loc, _ := browser.Evaluate[string](tab, "location.href")
		if hasRole(pageForms(tab), loc) {
			return loc, true
		}
	}
	return "", false
}

// fieldName names a field for evidence: its name, and the start of its
// label.
func fieldName(x field) string {
	label := x.Label
	if r := []rune(label); len(r) > 60 {
		label = string(r[:60]) + "…"
	}
	if x.Name == "" {
		return label
	}
	return x.Name + ": " + label
}
