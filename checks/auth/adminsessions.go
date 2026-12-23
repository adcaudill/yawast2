package auth

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(AdminSessions{}) }

const (
	ruleDisabledSession     = "auth.session.kept-after-disable"
	ruleAdminRevokeFails    = "auth.admin.session-revoke-ineffective"
	ruleAdminNoSessionEnder = "auth.admin.no-session-revoke"
	ruleAdminSetsPassword   = "auth.admin.sets-user-password" //nolint:gosec // a rule ID, not a credential
)

// AdminSessions tests what an administrator can do to a user's sessions,
// on an account the scan registers for it (with register:, an inbox, and
// an account given with role: admin), never anyone else's:
//
//   - ending them (ASVS V7.4.5): on the user's page in the site's
//     administration, a control that ends its sessions ("Revoke
//     sessions", "Log out everywhere"); pressed, the user's session must
//     end. No such control is reported, tentatively.
//   - disabling the user (V7.4.2): the administrator locks, deactivates,
//     suspends, or blocks it (or, with no way to, deletes it); once it no
//     longer signs in, a session it had must have ended.
//
// The user is found on the administration's user list (searched for its
// address), and nothing is pressed on a page that isn't its own (it shows
// the account's address or username, and no more than one other address).
type AdminSessions struct{}

func (AdminSessions) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.admin-sessions",
		Name: "Administrator ending a user's sessions",
		Description: "With register:, an inbox, and an account with role: admin, registers an account of its own, finds it in " +
			"the site's administration, ends its sessions there and then disables it (or deletes it), and reports a session " +
			"that survives either; and no way for an administrator to end a user's sessions.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth"},
		Rules:         []string{ruleDisabledSession, ruleAdminRevokeFails, ruleAdminNoSessionEnder, ruleAdminSetsPassword},
	}
}

// userListPaths are the administration's user lists of common products,
// tried after the administration area the crawl found.
var userListPaths = []string{"/admin/users", "/-/admin/users", "/admin/users/", "/users", "/admin/user", "/settings/users",
	"/wp-admin/users.php", "/administrator/index.php?option=com_users&view=users", "/admin_console/user_management/users",
	"/a/users", "/admin/accounts", "/admin/people", "/admin/members", "/manage/users", "/admin/user/list", "/admin/auth/user/",
	"/admin#/users"}

// userListLinks finds a page's links to its user list, same-origin, at
// most four.
const userListLinks = `(() => { const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const t = ((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '')).replace(/\s+/g, ' ').trim();
    if (!/^(all )?(users?|members|accounts|people|user (management|accounts|list)|manage users)$/i.test(t) || a.origin !== location.origin || out.includes(a.href)) continue;
    out.push(a.href); if (out.length === 4) break; }
  return JSON.stringify(out); })()`

// maxAdminPages bounds the pages searched for the user.
const maxAdminPages = 26

// Apart, when the administrator isn't the scan's own account: a site may
// allow a user one session.
func (AdminSessions) Apart(env *engine.Env) bool {
	cfg := env.Settings.Auth
	return cfg != nil && cfg.Register != nil && env.Settings.Inbox != nil && cfg.Primary() != nil && cfg.Primary().RoleName() != auth.RoleAdmin
}

func (AdminSessions) Run(ctx context.Context, env *engine.Env) error {
	cfg, in := env.Settings.Auth, env.Settings.Inbox
	if cfg == nil || cfg.Register == nil || in == nil {
		return nil
	}
	var admin *auth.Account
	for _, a := range cfg.Accounts {
		if a.RoleName() == auth.RoleAdmin && !a.Registered && a.Browser() {
			admin = a
			break
		}
	}
	if admin == nil {
		return nil // nobody to act as an administrator
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	acct, problem := registerOne(ctx, env, pool, in, cfg.Register, cfg.Register.Accounts()+2)
	if problem != "" {
		env.Note("an administrator ending a user's sessions not tested: registering an account for it failed (" + problem + ")")
		return nil
	}
	acct.Name = "registered-admin-test"
	id := browser.Identity{Email: acct.EmailOf(), Username: acct.Username}
	l := &lifecycle{env: env, pool: pool, acct: acct}
	first, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" {
		env.Note("an administrator ending a user's sessions not tested: the account registered for it (" + acct.EmailOf() +
			") didn't sign in (" + problem + "); it remains on the site")
		return nil
	}
	o := findOracle(ctx, env, first)
	if o == nil {
		env.Note("an administrator ending a user's sessions not tested: no page tells " + acct.EmailOf() +
			" signed in from not; it remains on the site")
		return nil
	}
	l.oracle, l.other = o, first
	signedIn := func(s *signedIn) bool {
		ex, err := o.get(ctx, env, s.session)
		return err == nil && o.isSignedIn(ex)
	}

	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if _, problem := signInTabWaiting(ctx, env, tab, admin); problem != "" {
		env.Note("an administrator ending a user's sessions not tested: " + admin.Name + " didn't sign in (" + problem + ")")
		return nil
	}
	page, list, query := findUserPage(ctx, env, tab, id)
	if page == "" && list != "" {
		// A list whose rows hold the actions, with no page per user
		// (Nextcloud's): only those.
		rowOnly(ctx, env, tab, l, o, admin, acct, id, list, query, first)
		return nil
	}
	if page == "" {
		env.Note("an administrator ending a user's sessions not tested: " + acct.EmailOf() + " not found in the site's " +
			"administration (its user lists, searched for the address); it remains on the site")
		return nil
	}
	env.Log.Debug("admin: the user's page", "page", page)

	// Ending its sessions (V7.4.5).
	at := finding.Location{URL: page}
	// The control, on the user's page or its edit page.
	act := func(kind string) []string {
		if tab.Navigate(ctx, page) != nil {
			return nil
		}
		if steps := tab.UserAction(ctx, kind, admin.Password(), id); steps != nil {
			return steps
		}
		if tab.Navigate(ctx, page) == nil && tab.OpenUserEdit(ctx, id) {
			return tab.UserAction(ctx, kind, admin.Password(), id)
		}
		return nil
	}
	// Choosing the user's password (V6.4.6): a field for it on the user's
	// page or its edit page.
	field := ""
	if tab.Navigate(ctx, page) == nil {
		field = tab.UserPasswordField(ctx, id)
	}
	if field == "" && tab.Navigate(ctx, page) == nil && tab.OpenUserEdit(ctx, id) {
		field = tab.UserPasswordField(ctx, id)
	}
	if field != "" {
		env.Emit(finding.Finding{RuleID: ruleAdminSetsPassword, Confidence: finding.ConfidenceFirm, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": here(tab), "field": field,
				"how": "the administration's page for a user has a field where the administrator chooses the user's password"}}})
	}

	steps := act("revoke")
	if steps == nil && list != "" && tab.Navigate(ctx, list) == nil {
		steps = tab.RowAction(ctx, "revoke", admin.Password(), id)
	}
	// A control that ends everyone's sessions answers V7.4.5 too; it
	// isn't pressed (it would sign out everyone).
	revokeAll := steps == nil && list != "" && tab.Navigate(ctx, list) == nil && tab.HasRevokeAll()
	env.Log.Debug("admin: ending the user's sessions", "steps", strings.Join(steps, "; "), "revoke_all", revokeAll)
	switch {
	case revokeAll:
		env.Note("the site's user list (" + list + ") has a control that ends every user's sessions; not pressed")
	case steps == nil:
		env.Emit(finding.Finding{RuleID: ruleAdminNoSessionEnder, Confidence: finding.ConfidenceTentative, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": page,
				"how": "the user's page in the site's administration has no control that ends the user's sessions"}}})
	case signedIn(first):
		env.Emit(finding.Finding{RuleID: ruleAdminRevokeFails, Confidence: finding.ConfidenceFirm, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": page, "steps": strings.Join(steps, "; "), "checked_at": o.url,
				"how": "after the administrator ended the user's sessions, a session the user had signed in is still signed in"}}})
	}

	// Disabling it (V7.4.2), with a session from before.
	before := first
	if steps != nil {
		if before, problem = signInAccount(ctx, env, acct, signInApart); problem != "" {
			env.Note("an administrator disabling a user not tested: " + acct.EmailOf() + " didn't sign in again (" + problem + ")")
			return nil
		}
	}
	// The account must sign in now, for its not signing in afterwards to
	// say it was disabled (and the oracle is checked against it).
	if !l.baseline(ctx) {
		env.Note("an administrator disabling a user not tested: " + acct.EmailOf() + " didn't sign in before anything was pressed")
		return nil
	}
	how := "disabled"
	steps = act("disable")
	if steps == nil && list != "" && tab.Navigate(ctx, list) == nil {
		steps = tab.RowAction(ctx, "disable", admin.Password(), id)
	}
	if steps == nil {
		how = "deleted"
		steps = act("delete")
	}
	// A user list's row: the links a site keeps there (WordPress's
	// "Delete", shown on hover).
	if steps == nil && list != "" && tab.Navigate(ctx, list) == nil {
		steps = tab.RowAction(ctx, "delete", admin.Password(), id)
	}
	env.Log.Debug("admin: disabling the user", "how", how, "steps", strings.Join(steps, "; "), "text", truncate(oneLine(tab.Text(600)), 400))
	if steps == nil {
		env.Note("an administrator disabling a user not tested: no control on " + page + " disables or deletes it; " +
			acct.EmailOf() + " remains on the site")
		return nil
	}
	if !l.signsInNoMore(ctx) {
		env.Note("an administrator disabling a user: " + page + " offered to (" + strings.Join(steps, "; ") +
			"), but " + acct.EmailOf() + " still signs in afterwards; it remains on the site")
		return nil
	}
	env.Note("the account the scan registered to test an administrator's actions (" + acct.EmailOf() + ") was " + how +
		" by " + admin.Name + ", at " + page)
	if signedIn(before) {
		env.Emit(finding.Finding{RuleID: ruleDisabledSession, Confidence: finding.ConfidenceFirm, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": page, "action": how, "steps": strings.Join(steps, "; "),
				"checked_at": o.url, "how": "a session signed in before an administrator " + how +
					" the account is still signed in after it (the account no longer signs in)"}}})
	}
	return nil
}

// findUserPage finds the user's page in the administration: on the user
// lists (the area the crawl found, the usual paths, and the lists those
// link to), as shown or searched for its address, then its username. It
// returns the page, and the list (searched) it was opened from; with no
// page, a list whose row shows the user, and what it was searched for.
func findUserPage(ctx context.Context, env *engine.Env, tab *browser.Tab, id browser.Identity) (string, string, string) {
	var pages []string
	if a := facts.AdminArea(env); a != nil && a.Hub != "" {
		pages = append(pages, a.Hub)
	}
	// A forum's or community's own profile page, which holds an
	// administrator's controls for the user (Flarum's /u/<name>): before
	// the lists, whose number would use up the pages tried.
	if id.Username != "" {
		for _, p := range []string{"/u/", "/users/", "/user/", "/@", "/profile/", "/members/"} {
			if u, err := env.Target.Parse(p + url.PathEscape(id.Username)); err == nil {
				pages = append(pages, u.String())
			}
		}
	}
	for _, p := range userListPaths {
		if u, err := env.Target.Parse(p); err == nil {
			pages = append(pages, u.String())
		}
	}
	rowList, rowQuery := "", ""
	seen := map[string]bool{}
	for i := 0; i < len(pages) && len(seen) < maxAdminPages && ctx.Err() == nil; i++ {
		p := pages[i]
		if seen[p] {
			continue
		}
		seen[p] = true
		if tab.Navigate(ctx, p) != nil {
			continue
		}
		// The user's own page, reached at its address, when it holds an
		// administrator's controls (a public profile doesn't).
		if tab.IsUserPage(id) && !tab.HasUserRow(id) && tab.OffersUserActions(ctx, id) {
			return here(tab), "", ""
		}
		if tab.Navigate(ctx, p) != nil {
			continue
		}
		if tab.OpenUser(ctx, id) {
			return here(tab), p, ""
		}
		for _, q := range []string{id.Email, id.Username} {
			if q == "" {
				continue
			}
			if tab.Navigate(ctx, p) != nil || !tab.SearchUsers(ctx, q) {
				break
			}
			list := here(tab)
			// The row, before anything is pressed (a list that draws only
			// the rows in view, and keeps its search out of the address,
			// shows it only now: Nextcloud's).
			hasRow := tab.HasUserRow(id)
			if tab.OpenUser(ctx, id) {
				return here(tab), list, ""
			}
			if hasRow && rowList == "" {
				rowList, rowQuery = list, q
			}
		}
		_ = tab.Navigate(ctx, p)
		if s, err := browser.Evaluate[string](tab, userListLinks); err == nil {
			var links []string
			if json.Unmarshal([]byte(s), &links) == nil {
				for _, l := range links {
					if !seen[l] && !slices.Contains(pages, l) {
						pages = slices.Insert(pages, i+1, l)
					}
				}
			}
		}
	}
	return "", rowList, rowQuery
}

// rowOnly tests what a user list's row offers, for a site with no page
// per user: ending the user's sessions, then disabling (or deleting) it,
// from the row's own controls or menu.
func rowOnly(ctx context.Context, env *engine.Env, tab *browser.Tab, l *lifecycle, o *oracle, admin, acct *auth.Account,
	id browser.Identity, list, query string, first *signedIn) {
	// The list, showing the user's row: searched again when it doesn't
	// (one that draws only the rows in view, its search not in its address).
	openRow := func() bool {
		if tab.Navigate(ctx, list) != nil {
			return false
		}
		return tab.HasUserRow(id) || (query != "" && tab.SearchUsers(ctx, query) && tab.HasUserRow(id))
	}
	at := finding.Location{URL: list}
	signedIn := func(s *signedIn) bool {
		ex, err := o.get(ctx, env, s.session)
		return err == nil && o.isSignedIn(ex)
	}
	var steps []string
	if openRow() {
		steps = tab.RowAction(ctx, "revoke", admin.Password(), id)
	}
	revokeAll := steps == nil && openRow() && tab.HasRevokeAll()
	env.Log.Debug("admin: ending the user's sessions, from its row", "steps", strings.Join(steps, "; "), "revoke_all", revokeAll)
	switch {
	case revokeAll:
		env.Note("the site's user list (" + list + ") has a control that ends every user's sessions; not pressed")
	case steps == nil:
		env.Emit(finding.Finding{RuleID: ruleAdminNoSessionEnder, Confidence: finding.ConfidenceTentative, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": list,
				"how": "the user's row in the site's administration has no control that ends the user's sessions"}}})
	case signedIn(first):
		env.Emit(finding.Finding{RuleID: ruleAdminRevokeFails, Confidence: finding.ConfidenceFirm, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": list, "steps": strings.Join(steps, "; "), "checked_at": o.url,
				"how": "after the administrator ended the user's sessions, a session the user had signed in is still signed in"}}})
	}
	before := first
	if steps != nil {
		var problem string
		if before, problem = signInAccount(ctx, env, acct, signInApart); problem != "" {
			return
		}
	}
	if !l.baseline(ctx) {
		env.Note("an administrator disabling a user not tested: " + acct.EmailOf() + " didn't sign in before anything was pressed")
		return
	}
	how := "disabled"
	steps = nil
	if openRow() {
		steps = tab.RowAction(ctx, "disable", admin.Password(), id)
	}
	if steps == nil && openRow() {
		how = "deleted"
		steps = tab.RowAction(ctx, "delete", admin.Password(), id)
	}
	env.Log.Debug("admin: disabling the user, from its row", "how", how, "steps", strings.Join(steps, "; "))
	if steps == nil {
		env.Note("an administrator disabling a user not tested: the user's row on " + list + " has no control that disables or deletes it; " +
			acct.EmailOf() + " remains on the site")
		return
	}
	if !l.signsInNoMore(ctx) {
		env.Note("an administrator disabling a user: the row on " + list + " offered to (" + strings.Join(steps, "; ") +
			"), but " + acct.EmailOf() + " still signs in afterwards; it remains on the site")
		return
	}
	env.Note("the account the scan registered to test an administrator's actions (" + acct.EmailOf() + ") was " + how +
		" by " + admin.Name + ", from its row at " + list)
	if signedIn(before) {
		env.Emit(finding.Finding{RuleID: ruleDisabledSession, Confidence: finding.ConfidenceFirm, Location: at,
			Evidence: finding.Evidence{Data: map[string]string{"page": list, "action": how, "steps": strings.Join(steps, "; "),
				"checked_at": o.url, "how": "a session signed in before an administrator " + how +
					" the account is still signed in after it (the account no longer signs in)"}}})
	}
}

func here(tab *browser.Tab) string {
	s, _ := browser.Evaluate[string](tab, "location.href")
	return s
}
