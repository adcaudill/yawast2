package auth

import (
	"cmp"
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
)

// Registration by invitation (register.invite), for a site whose accounts
// are made by an administrator, or by another user: an account given to
// the scan signs in, finds the site's form that invites or adds a user,
// and invites an address of the inbox, once for each account; then the
// invitation is taken up in a browser of its own.

// invitePaths are the pages that invite or add a user in common products
// and frameworks, tried after the links the inviter's pages show (and
// before the user lists, userListPaths).
var invitePaths = []string{"/users/new", "/admin/users/new", "/users/create", "/admin/users/create", "/settings/users/create",
	"/-/admin/users/new", "/users/invite", "/admin/invites", "/invite", "/invitations/new", "/wp-admin/user-new.php", "/settings/members",
	"/settings/team", "/settings/people", "/settings/users", "/admin/people", "/team", "/members"}

// maxInvitePages bounds the pages searched for the form.
const maxInvitePages = 45

// inviting keeps the scan's invitations to one at a time (each signs the
// same account in), and what the first learned for the next ones.
type inviting struct {
	mu sync.Mutex
	// url and press are where the form was found: the page, and the
	// control on it that opens it, if one does.
	url   string
	press []string
	// start is the page signing in led to, where the search begins.
	start string
	// menu is the page's menu to open first (from 1), 0 for none.
	menu int
	// bad are the pages whose form the site refused, not looked at again.
	bad map[string]bool
	// problem is why no invitation can be sent, which the next would only
	// find again (the inviter doesn't sign in; there's no form).
	problem string
	// noMail: an invitation was taken up without an email.
	noMail bool
	// needRole: the form's role must be chosen.
	needRole bool
	// sent: an invitation was sent, by the form at url.
	sent bool
}

var invitingKey = engine.NewKey[*inviting]("auth.inviting")

// invitation is what sending one gave.
type invitation struct {
	mark  inbox.Mark
	by    string
	shown browser.Shown // what the inviter's page showed to pass on
	// typed: the inviter's form took the account's password.
	typed bool
	// shared: the link is one for anybody, not this account's own.
	shared bool
	// mails: the form, or the page after it, says the site emails.
	mails bool
}

var (
	// adminRoles are roles never given to an account the scan makes.
	adminRoles = regexp.MustCompile(`(?i)admin|owner|\bsuper|\broot\b|manager|moderator|maintainer|full (access|control)|\ball\b`)
	// roleRanks are ordinary roles, the one to give first.
	roleRanks = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^(user|member|standard|regular|basic|normal|employee|staff)s?\b|\b(standard|regular|basic|normal|ordinary) (user|member)|registered`),
		regexp.MustCompile(`(?i)view|read|subscriber|guest|limited`),
		regexp.MustCompile(`(?i)user|member|contribut|author|edit|writ|collaborat|develop|agent|customer`),
	}
	invitedWords = regexp.MustCompile(`(?i)\b(invit(?:e|es|ation|ations)|user|account|member|e-?mail)\b[^.\n]{0,80}\b(sent|created|added|saved|registered|successful(?:ly)?)\b|\b(sent|created|added|invited)\b[^.\n]{0,40}\b(invit|user|account|member|success)`)
	mailWords    = regexp.MustCompile(`(?i)\b(invit(?:e|es|ation|ations)|e-?mail)\b[^.\n]{0,60}\bsent\b|\bsent\b[^.\n]{0,40}\b(invit|e-?mail)|check (his|her|their|your) (e-?mail|inbox)|will receive an e-?mail`)
	refusal      = regexp.MustCompile(`(?i)[^.\n]{0,80}\b(error|invalid|required|must|cannot|can't|not allowed|failed|already|too (short|weak|common))\b[^.\n]{0,100}`)
	// takeUp and refuseLink tell the link that takes up an invitation, and
	// the ones not to open, in the email that brings it.
	takeUp     = regexp.MustCompile(`(?i)invit|accept|join|activat|confirm|verif|token|set[-_]?(up|pass)|password|reset|register|sign[-_]?up|action=rp|welcome|\bkey=`)
	refuseLink = regexp.MustCompile(`(?i)declin|reject|refus|unsubscrib|report|help|support|docs?\b`)
)

// inviteOne makes account i by invitation: sent by the inviter, taken up
// by the link the site emails (or shows the inviter), or with the password
// it was given; then a sign-in shows it works.
func inviteOne(ctx context.Context, env *engine.Env, pool *browser.Pool, in *inbox.Inbox, r *auth.Register, i int) (*auth.Account, string) {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, "the headless browser could not start (" + err.Error() + ")"
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	s := &signup{env: env, r: r, invited: true}
	s.newIdentity()
	st := engine.GetOrInit(env.KB, invitingKey, func() *inviting { return &inviting{} })
	inv, problem := st.send(ctx, env, pool, in, s)
	if problem != "" {
		return nil, problem
	}
	s.tab = tab

	act := activation{email: s.email, invited: true}
	links := inv.shown.Links
	// The email, if the site sends one: waited for less when the inviter
	// has all it takes.
	wait := in.Timeout()
	if inv.shared {
		wait = time.Millisecond // there's none
	} else if !inv.mails && (inv.typed || len(links) > 0 || len(inv.shown.Secrets) > 0) {
		wait = noConfirmWait
		st.mu.Lock()
		if st.noMail {
			wait = 3 * time.Second
		}
		st.mu.Unlock()
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	m, werr := in.WaitFor(wctx, inv.mark, s.email)
	cancel()
	switch {
	case werr == nil:
		s.confirmed = true
		if pw, typed := passwordIn(m, s.password); !strings.Contains(pw, "://") {
			act.password, act.typed = pw, typed && inv.typed
		}
		links = append(inviteLinks(m.Links(site)), links...)
	case !inv.typed && len(links) == 0 && len(inv.shown.Secrets) == 0:
		why := "no invitation reached " + s.email + " within " + wait.String() + " (" + werr.Error() + "), and " + inv.by + "'s page showed no link or password to pass on"
		if t := oneLine(s.said); t != "" {
			why += "; it said: " + truncate(t, 160)
		}
		return nil, why
	}
	if act.password == "" && len(inv.shown.Secrets) > 0 {
		act.password = inv.shown.Secrets[0]
	}

	if inv.typed {
		// The account is made, with its password: a link that carries no
		// token (the site's sign-in page) takes nothing up.
		links = slices.DeleteFunc(links, func(l string) bool { return len(linkToken(l, s.email, s.username)) < 8 })
	}
	accepted, problem := s.accept(ctx, in, links, &act)
	if problem != "" {
		return nil, "taking up the invitation failed: " + problem
	}
	if inv.shared {
		// Its token isn't this account's to judge, nor used up.
		act.link, act.token = "", ""
	}
	if !s.passwordSet {
		// No page set a password: the one the account was given.
		given := cmp.Or(act.password, s.password)
		if act.password == "" && !inv.typed {
			given = ""
		}
		if given == "" {
			s.passwordless = true
		} else {
			s.password = given
			s.replaceGiven(ctx)
			// The site's own, still in use: finish signs in with it.
			s.passwordless = act.password != "" && !act.typed && !s.passwordSet
		}
	}
	env.HTTP.AddSecrets(s.password)
	env.Log.Debug("invited", "by", inv.by, "email", s.email, "emailed", werr == nil, "accepted", accepted, "typed", inv.typed,
		"password_set", s.passwordSet, "passwordless", s.passwordless, "text", truncate(oneLine(s.said), 300))
	acct, problem := s.finish(ctx, act, i)
	if problem == "" && werr != nil && !inv.shared {
		st.mu.Lock()
		st.noMail = true
		st.mu.Unlock()
	}
	return acct, problem
}

// inviteLinks orders an invitation's links: those that take it up first,
// without those that turn it down.
func inviteLinks(links []string) []string {
	links = slices.DeleteFunc(slices.Clone(links), func(l string) bool {
		u, err := url.Parse(l)
		return err != nil || refuseLink.MatchString(u.Path)
	})
	rank := func(l string) int {
		if u, err := url.Parse(l); err == nil && takeUp.MatchString(u.RequestURI()+"#"+u.Fragment) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(links, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
	return links
}

// send has the inviter invite s's address (with another when the site
// refuses it), and returns what that gave.
func (st *inviting) send(ctx context.Context, env *engine.Env, pool *browser.Pool, in *inbox.Inbox, s *signup) (*invitation, string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.problem != "" {
		return nil, st.problem
	}
	by, err := env.Settings.Auth.Inviter()
	if err != nil {
		return nil, "no account to invite with: " + err.Error()
	}
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, "the headless browser could not start (" + err.Error() + ")"
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	session, problem := signInTabWaiting(ctx, env, tab, by)
	if problem != "" {
		problem = by.Name + ", who invites, didn't sign in (" + problem + ")"
		if ctx.Err() == nil {
			st.problem = problem
		}
		return nil, problem
	}
	if st.start == "" {
		st.start = cmp.Or(session.landing, here(tab))
	}
	s.tab = tab
	inv := &invitation{by: by.Name}
	// The link the site gives to pass on to anybody, where it invites by
	// that alone, or won't send an email (Mattermost's, by default).
	shared := func() bool {
		l := tab.CopyInviteLink(ctx)
		if u, err := url.Parse(l); err != nil || l == "" || !strings.EqualFold(u.Hostname(), site) {
			return false
		}
		env.Log.Debug("the site's invitation link", "by", by.Name, "page", here(tab))
		inv.shown.Links, inv.shared, inv.typed, inv.mails = []string{l}, true, false, false
		return true
	}
	if st.bad == nil {
		st.bad = map[string]bool{}
	}
	reason := ""
	sent := st.sent // the form is known to work
	again := ""     // the address to send once more
	for try := 0; try < 5 && ctx.Err() == nil; try++ {
		if !st.open(ctx, env, tab, s.r.Invite.URL) {
			where := "the pages " + by.Name + " can reach"
			if s.r.Invite.URL != "" {
				where = s.r.Invite.URL
			}
			if reason != "" {
				st.problem = "the site refused the invitation form (it said: " + truncate(reason, 160) + "), and no other was found (set register.invite.url, or register.fields)"
				return nil, st.problem
			}
			problem := "no form that invites or adds a user found on " + where + " (set register.invite.url)"
			if ctx.Err() == nil && try == 0 {
				st.problem = problem
			}
			return nil, problem
		}
		form, err := tab.FindInvite()
		if err != nil || !form.Found {
			if inv.mark, err = in.Mark(ctx); err != nil {
				return nil, err.Error()
			}
			if shared() {
				return inv, ""
			}
			return nil, "the invitation form went away"
		}
		// The role first: choosing one may redraw the form.
		role, problem := chooseRole(ctx, tab, form, s.r.Invite.Role, st.needRole)
		if problem != "" {
			st.problem = problem
			return nil, problem
		}
		if again, err := tab.FindInvite(); err == nil && again.Found {
			form = again
		}
		// Whatever the control was: never an administrator, unasked.
		if form.Admin != "" && s.r.Invite.Role == "" {
			st.problem = "the invitation form would make the account " + form.Admin + ", and yawast found no way to choose another role; set register.invite.role"
			return nil, st.problem
		}
		inv.typed = form.Has("password")
		if inv.typed && s.passwords == nil && !s.choosePassword(form) {
			return nil, "no password yawast makes fits the invitation form's rules (" + truncate(form.Rules.Hint, 120) + ")"
		}
		if inv.typed {
			env.HTTP.AddSecrets(s.password)
		}
		if again == "" || again != s.email { // sent again: its email may be the first's
			if inv.mark, err = in.Mark(ctx); err != nil {
				return nil, err.Error()
			}
		}
		before, formAt := tab.Shown(), here(tab)
		if _, err := tab.SubmitInvite(ctx, s.value); err != nil {
			return nil, "sending the invitation failed (" + err.Error() + ")"
		}
		s.said = tab.Text(3000)
		inv.shown = passOn(before, tab.Shown(), s)
		held := tab.Holds(s.email)
		if held {
			// Perhaps the page is still acting on it: once more, shortly.
			if idle.Sleep(ctx, time.Second, "the site to take the invitation") != nil {
				return nil, ctx.Err().Error()
			}
			s.said = tab.Text(3000)
			inv.shown = passOn(before, tab.Shown(), s)
			held = tab.Holds(s.email)
		}
		env.HTTP.AddSecrets(inv.shown.Secrets...)
		text := oneLine(s.said)
		for _, p := range append(inv.shown.Secrets, s.password) {
			if p != "" {
				text = strings.ReplaceAll(text, p, "[password]")
			}
		}
		inv.mails = form.Has("sendmail") || mailWords.MatchString(s.said)
		env.Log.Debug("invitation form sent", "by", by.Name, "page", here(tab), "email", s.email, "role", role, "held", held,
			"links", len(inv.shown.Links), "text", truncate(text, 300))
		// The form back as it was, blank, with no word that it was sent:
		// perhaps the page drew itself again as it was filled (Ghost's).
		// Once more, with the same address.
		blank := false
		if !held && again != s.email && !invitedWords.MatchString(s.said) && here(tab) == formAt && len(inv.shown.Links)+len(inv.shown.Secrets) == 0 {
			f, err := tab.FindInvite()
			blank = err == nil && f.Found
		}
		if blank {
			env.Log.Debug("the invitation form came back blank; sending it again", "email", s.email)
			again = s.email
			continue
		}
		// The new user's own page holds the address too (Redmine's, which
		// also says "must change password"): another page, saying the user
		// was made, and showing no error.
		wrong := tab.Errors()
		done := invitedWords.MatchString(s.said) && wrong == "" && (!refusal.MatchString(s.said) || here(tab) != formAt)
		if !held || done || len(inv.shown.Links) > 0 || len(inv.shown.Secrets) > 0 {
			st.sent = true
			return inv, ""
		}
		// The form still holds the address: refused. The page says why.
		if wrong != "" {
			s.said = wrong + "\n" + s.said
		}
		reason = oneLine(cmp.Or(wrong, firstMatch(refusal, s.said)))
		switch {
		case mailTaken.MatchString(s.said) && again == s.email:
			// Sent the first time, after all.
			st.sent = true
			return inv, ""
		case serverTrouble.MatchString(s.said) && s.troubled < 2:
			// The same address: the site may have made the account before
			// it failed (Directus's), and another each time would stay.
			s.troubled++
			again = s.email
			if idle.Sleep(ctx, signupTroubleWait, "the site to take the invitation") != nil {
				return nil, ctx.Err().Error()
			}
		case pwRefused.MatchString(s.said) && s.tried+1 < len(s.passwords):
			s.tried++
			s.password = s.passwords[s.tried]
		case mailTaken.MatchString(s.said):
			s.newIdentity()
		case mailRefused.MatchString(s.said):
			return nil, "the site refused the address " + s.email + " (" + truncate(firstMatch(mailRefused, s.said), 120) +
				"); if it refuses plus-addresses, give the inbox an address on a catch-all domain, or oob: true"
		case userRefused.MatchString(s.said) && !s.lettersOnly:
			s.lettersOnly = true
			s.newIdentity()
		default:
			if shared() {
				return inv, ""
			}
			// Perhaps the role left unchosen (a custom control, which
			// doesn't say it must be) is what it needs.
			if form.RoleControl == "combobox" && role == "" && !st.needRole {
				st.needRole = true
				continue
			}
			// Perhaps the form wasn't for users of the site (Ghost's "New
			// member" adds a newsletter's reader): another page's, if any.
			if s.r.Invite.URL == "" && len(st.bad) < 3 && !sent {
				st.bad[st.url] = true
				env.Log.Debug("the form refused; looking for another", "page", st.url, "said", truncate(reason, 160))
				st.url, st.press, st.menu = "", nil, 0
				// Off the page: a half-filled form may ask not to be left.
				_ = tab.Navigate(ctx, "about:blank")
				continue
			}
			missing := tab.Missing()
			why := "the site refused the invitation form"
			if len(missing) > 0 {
				why += " (it needs " + strings.Join(missing, ", ") + ": set register.fields)"
			} else if reason != "" {
				why += " (it said: " + truncate(reason, 160) + ")"
			}
			st.problem = why
			return nil, why
		}
	}
	return nil, "the site refused the invitation form each time (it said: " + truncate(reason, 160) + ")"
}

// passOn is what the page shows after the form that it didn't before: the
// links that look like an invitation, and passwords (not the one typed).
func passOn(before, after browser.Shown, s *signup) browser.Shown {
	var out browser.Shown
	for _, l := range after.Links {
		u, err := url.Parse(l)
		if err != nil || slices.Contains(before.Links, l) {
			continue
		}
		if tok := linkToken(l, s.email, s.username); len(tok) >= 8 && takeUp.MatchString(u.RequestURI()+"#"+u.Fragment) {
			out.Links = append(out.Links, l)
		}
	}
	for _, p := range after.Secrets {
		if p != s.password && !slices.Contains(before.Secrets, p) {
			out.Secrets = append(out.Secrets, p)
		}
	}
	return out
}

// chooseRole picks the role the invitation gives: want, or an ordinary one
// (the form's own choice, unless it's an administrator's). It returns the
// role, or why the invitation can't be sent: never one that would make
// the account an administrator without being asked for.
func chooseRole(ctx context.Context, tab *browser.Tab, form browser.SignupForm, want string, need bool) (string, string) {
	roles, control := form.Roles, form.RoleControl
	if control == "" {
		if want != "" {
			return "", "the invitation form offers no choice of role (register.invite.role is " + want + ")"
		}
		return "", ""
	}
	if control == "combobox" {
		cur := roles[0]
		if want == "" && !need && (!cur.Chosen || !adminRoles.MatchString(cur.Label)) || want != "" && strings.EqualFold(cur.Label, want) {
			return cur.Label, ""
		}
		roles = tab.OpenRoles(ctx)
	}
	i, problem := pickRole(roles, want, control == "checkbox")
	if problem != "" {
		return "", problem
	}
	if i < 0 || roles[i].Chosen && control != "combobox" {
		if i < 0 {
			return "", ""
		}
		return roles[i].Label, ""
	}
	if !tab.ChooseRole(control, i) {
		return "", "the invitation form's role " + roles[i].Label + " couldn't be chosen"
	}
	return roles[i].Label, ""
}

// pickRole returns the index of the role to give, -1 for none (of a group
// of boxes), or why there's none to give.
func pickRole(roles []browser.RoleOption, want string, none bool) (int, string) {
	var labels []string
	for _, r := range roles {
		labels = append(labels, r.Label)
	}
	if want != "" {
		for _, same := range []func(string) bool{
			func(l string) bool { return strings.EqualFold(l, want) },
			func(l string) bool { return strings.Contains(strings.ToLower(l), strings.ToLower(want)) },
		} {
			if i := slices.IndexFunc(labels, same); i >= 0 {
				return i, ""
			}
		}
		return -1, "the invitation form has no role " + want + " (it has: " + truncate(strings.Join(labels, ", "), 200) + ")"
	}
	// The form's own choice, when it gives nothing of an administrator's.
	chosen := -1
	for i, r := range roles {
		if r.Chosen && adminRoles.MatchString(r.Label) {
			chosen = -1
			break
		}
		if r.Chosen && chosen < 0 {
			chosen = i
		}
	}
	if chosen >= 0 {
		return chosen, ""
	}
	for _, re := range roleRanks {
		for i, l := range labels {
			if re.MatchString(l) && !adminRoles.MatchString(l) {
				return i, ""
			}
		}
	}
	// The one there is.
	if !none && len(labels) == 1 && !adminRoles.MatchString(labels[0]) {
		return 0, ""
	}
	if none && !slices.ContainsFunc(roles, func(r browser.RoleOption) bool { return r.Chosen }) {
		return -1, ""
	}
	return -1, "the invitation form offers no role yawast knows for an ordinary user's (it has: " +
		truncate(strings.Join(labels, ", "), 200) + "); set register.invite.role"
}

// open brings tab to the form that invites or adds a user: where it was
// found before, at configured, or found from the page signing in led to.
func (st *inviting) open(ctx context.Context, env *engine.Env, tab *browser.Tab, configured string) bool {
	found := func() bool {
		f, err := tab.FindInvite()
		return err == nil && f.Found || tab.OffersInviteLink()
	}
	again := func(page string) error {
		if err := load(ctx, tab, page); err != nil {
			return err
		}
		if !found() {
			tab.CloseModals(ctx)
		}
		return nil
	}
	if st.url != "" {
		if again(st.url) != nil {
			return false
		}
		if st.menu > 0 {
			if tab.MenuTriggers() < st.menu || !tab.OpenMenu(ctx, st.menu-1) {
				return false
			}
			tab.SettleBriefly(ctx)
		}
		for _, text := range st.press {
			i := slices.IndexFunc(tab.InviteControls(), func(c browser.Control) bool { return c.Text == text })
			if i < 0 || !tab.PressInviteControl(ctx, i) {
				return false
			}
		}
		return found()
	}
	keep := func(page string, press ...string) bool {
		if st.bad[page] {
			return false
		}
		st.url, st.press = page, press
		env.Log.Debug("the form that invites", "page", page, "pressed", strings.Join(press, " > "))
		return true
	}
	// look looks for the form on the page the tab is on: as it is, then
	// behind each control that invites (and one in a menu that opens).
	look := func(page string) (bool, []string) {
		if found() {
			return keep(page), nil
		}
		var links []string
		pressed := 0
		tab.CloseModals(ctx)
		for i, c := range tab.InviteControls() {
			if c.Href != "" {
				links = append(links, c.Href)
				continue
			}
			if pressed > 0 && (again(page) != nil || len(tab.InviteControls()) <= i) {
				break
			}
			pressed++
			if !tab.PressInviteControl(ctx, i) {
				continue
			}
			if found() {
				if at := here(tab); at != page && load(ctx, tab, at) == nil && found() {
					return keep(at), nil // a page of its own
				}
				if again(page) == nil {
					_ = tab.InviteControls()
					if tab.PressInviteControl(ctx, i) && found() {
						return keep(page, c.Text), nil
					}
				}
				continue
			}
			for j, d := range tab.InviteControls() {
				if d.Href != "" {
					links = append(links, d.Href)
				} else if d.Text != c.Text && tab.PressInviteControl(ctx, j) {
					if found() {
						return keep(page, c.Text, d.Text), nil
					}
					break
				}
			}
		}
		return false, links
	}
	if configured != "" {
		u, err := env.Target.Parse(configured)
		if err != nil || load(ctx, tab, u.String()) != nil {
			return false
		}
		ok, links := look(u.String())
		for _, l := range links {
			if ok || ctx.Err() != nil {
				break
			}
			if load(ctx, tab, l) == nil && found() {
				ok = keep(l)
			}
		}
		return ok
	}
	start := st.start
	pages := []string{start}
	for _, p := range slices.Concat(invitePaths, userListPaths) {
		if u, err := env.Target.Parse(p); err == nil {
			pages = append(pages, u.String())
		}
	}
	seen := map[string]bool{}
	for i := 0; i < len(pages) && len(seen) < maxInvitePages && ctx.Err() == nil; i++ {
		p := pages[i]
		if seen[p] || st.bad[p] {
			continue
		}
		seen[p] = true
		if load(ctx, tab, p) != nil {
			continue
		}
		at := here(tab)
		if at != p && at != start && seen[at] || st.bad[at] {
			continue // sent back to a page already read
		}
		seen[at] = true
		ok, links := look(at)
		if ok {
			return true
		}
		if i == 0 {
			// Behind the first page's menus (Mattermost's team menu).
			if st.menus(ctx, tab, start, found, keep) {
				return true
			}
		}
		if len(links) == 0 || len(seen) < 6 {
			if load(ctx, tab, at) == nil {
				links = append(links, tab.UserAdminLinks()...)
			}
		}
		n := i + 1
		for _, l := range links {
			if !seen[l] && !slices.Contains(pages[:n], l) {
				pages = slices.Insert(pages, n, l)
				n++
			}
		}
	}
	return false
}

// load opens a page anew: one whose address differs only after the "#" (an
// app's own routes) wouldn't load again, and may still be drawing what was
// there (Ghost's settings).
func load(ctx context.Context, tab *browser.Tab, page string) error {
	if strings.Contains(page, "#") {
		_ = tab.Navigate(ctx, "about:blank")
	}
	return tab.Navigate(ctx, page)
}

// menus looks for the control in the page's menus: those of page, opened
// one at a time.
func (st *inviting) menus(ctx context.Context, tab *browser.Tab, page string, found func() bool, keep func(string, ...string) bool) bool {
	if load(ctx, tab, page) != nil {
		return false
	}
	n := min(tab.MenuTriggers(), 8)
	for i := 0; i < n && ctx.Err() == nil; i++ {
		if i > 0 && load(ctx, tab, page) != nil {
			return false
		}
		if tab.MenuTriggers() <= i || !tab.OpenMenu(ctx, i) {
			continue
		}
		tab.SettleBriefly(ctx)
		for j, c := range tab.InviteControls() {
			if c.Href != "" {
				continue
			}
			if tab.PressInviteControl(ctx, j) && found() {
				st.menu = i + 1
				return keep(page, c.Text)
			}
			break
		}
	}
	return false
}

// accept takes the invitation up, by the first of links that opens a page
// to take it up on: a form with a new password (and a name), a control
// that accepts, and a confirmation email after it, if the site sends one.
// It reports whether anything was taken up.
func (s *signup) accept(ctx context.Context, in *inbox.Inbox, links []string, act *activation) (bool, string) {
	if len(links) > 4 {
		links = links[:4]
	}
	mark, merr := in.Mark(ctx)
	for _, link := range links {
		addLinkSecrets(s.env, link)
		if s.tab.Navigate(ctx, link) != nil {
			continue
		}
		taken := false
		s.said = ""
		for range 6 {
			if ctx.Err() != nil || s.passwordSet {
				break
			}
			if f, err := s.find(); err == nil && f.Found {
				if problem := s.fill(ctx); problem != "" {
					return false, problem
				}
				taken = true
				s.passwordSet = !s.passwordless
				s.env.HTTP.AddSecrets(s.password)
				continue
			}
			if lf, err := s.tab.FindLogin(); err == nil && (!lf.Found || !lf.Identifier) {
				s.password = cmp.Or(s.password, randomPassword())
				if set, _ := s.tab.SetPassword(ctx, s.password, browser.Identity{Email: s.email, Username: s.username}); set {
					taken, s.passwordSet = true, true
					s.said = s.tab.Text(1500)
					break
				}
			}
			if s.tab.PressAccept(ctx) == "" {
				break
			}
			taken = true
		}
		if !taken {
			continue
		}
		act.link, act.at, act.token = link, time.Now(), linkToken(link, s.email, s.username)
		// The address, confirmed again after the sign-up.
		if merr == nil && confirmWords.MatchString(s.said) {
			wctx, cancel := context.WithTimeout(ctx, noConfirmWait)
			m, err := in.WaitFor(wctx, mark, s.email)
			cancel()
			if err == nil {
				if ls := m.Links(s.env.Target.Hostname()); len(ls) > 0 && s.tab.Navigate(ctx, ls[0]) == nil {
					s.tab.PressOnly(ctx)
					s.tab.Settle(ctx)
				}
			}
		}
		return true, ""
	}
	return false, ""
}

// replaceGiven signs in with the password the account was given (typed by
// the inviter, or made by the site), and sets another when the site asks
// for one at the first sign-in.
func (s *signup) replaceGiven(ctx context.Context) {
	for _, user := range []string{s.email, s.username} {
		acct := &auth.Account{Name: "invited", Email: s.email, Registered: true, Form: &auth.Form{User: user, Password: auth.NewSecret(s.password)}}
		s.env.HTTP.AddSecrets(s.password)
		in, problem := signInTabWaiting(ctx, s.env, s.tab, acct)
		if problem == "" && in.landing != "" {
			// Back where signing in led: a first sign-in's new password.
			_ = s.tab.Navigate(ctx, in.landing)
		}
		next := randomPassword()
		s.env.HTTP.AddSecrets(next)
		set := false
		if c := s.tab.FindPasswordChange(); c.Found {
			set = s.tab.ChangePassword(ctx, s.password, next)
		} else if lf, err := s.tab.FindLogin(); err == nil && !lf.Found && changePage.MatchString(here(s.tab)) {
			set, _ = s.tab.SetPassword(ctx, next, browser.Identity{Email: s.email, Username: s.username})
		}
		if set {
			s.said = s.tab.Text(1500)
			s.password, s.passwordSet = next, true
			return
		}
		if problem == "" {
			return
		}
	}
}
