package auth_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// inviteOpts are the ways a site invites.
type inviteOpts struct {
	// give is how the account gets to its user: "link" (emailed, the
	// default), "shown" (a link on the inviter's page, no email), "typed"
	// (the inviter types the password), "temp" (the site emails a
	// password), "tempshown" (it shows the inviter one), "shared" (one
	// link for anybody, which a button copies).
	give string
	// change: the first sign-in must set another password.
	change bool
	// accept: the link opens a page with a button, then the form.
	accept bool
	// where is where the form is: a page linked as "Users" (the default),
	// "dialog" (a button on that page), "menu" (a menu's item, a dialog),
	// "hidden" (no link leads to it), or "none".
	where string
	// role is the form's control: "select" (the default, an administrator
	// chosen), "radio", "boxes", "combobox", "plain", "stuck", "onlyadmin", or "none".
	role string
	// taken: the first address is refused as taken.
	taken bool
	// company: a field yawast doesn't know, which the site needs.
	company bool
	// decoy: a form that adds a newsletter's reader comes first, and
	// refuses.
	decoy bool
	// trouble: the first time an address is sent the site makes the
	// account, then fails; sent again, it emails the invitation.
	trouble bool
	// redraw: the first form sent comes back blank, nothing done.
	redraw bool
	// wizard: the home page has a dialog that invites, which asks for a
	// project first (OpenProject's), and not who.
	wizard bool
	// slow: the new password is taken after a moment, the form and its
	// hint still shown.
	slow bool
}

type invited struct {
	name, email, password, role, by string
	active, change                  bool
}

type inviteApp struct {
	mu      sync.Mutex
	users   map[string]*invited // by email
	tokens  map[string]*invited
	decoys  int
	tried   int
	sent    int
	strange []string // requests an inviter shouldn't have to make
}

func newInviteApp(t *testing.T, box *imapmemserver.User, o inviteOpts) (*httptest.Server, *inviteApp) {
	t.Helper()
	a := &inviteApp{users: map[string]*invited{}, tokens: map[string]*invited{}}
	a.users["admin@example.com"] = &invited{name: "admin", email: "admin@example.com", password: "Admin-pass-123", role: "Administrator", active: true}
	a.users["carol@example.com"] = &invited{name: "carol", email: "carol@example.com", password: "Carol-pass-123", role: "Member", active: true}
	a.tokens["shared-token-0123456789"] = nil
	who := map[string]*invited{}
	var srv *httptest.Server
	page := func(w http.ResponseWriter, title, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><html><head><title>"+title+" - Intranet</title></head><body>"+body+"</body></html>")
	}
	current := func(r *http.Request) *invited {
		c, err := r.Cookie("sid")
		if err != nil {
			return nil
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return who[c.Value]
	}
	mail := func(to, subject, body string) {
		msg := "From: Intranet <no-reply@intranet.example>\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: " + time.Now().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/html\r\n\r\n" + body + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
	}
	nav := func(u *invited) string {
		s := `<nav><a href="/home">Home</a> `
		if o.decoy {
			s += `<a href="/readers/new">New member</a> `
		}
		if o.where != "hidden" && o.where != "none" && o.where != "menu" {
			s += `<a href="/people">Users</a> `
		}
		if o.where == "menu" {
			s += `<button aria-haspopup="true" onclick="document.getElementById('m').style.display='block'">Workspace menu</button>` +
				`<div id="m" role="menu" style="display:none"><button role="menuitem" onclick="document.getElementById('d').style.display='block'">Invite people</button></div>`
		}
		return s + `<a href="/logout">Sign out</a> <span>` + u.name + `</span></nav>`
	}
	role := map[string]string{
		"":          `<label>Role <select name="role"><option selected>Administrator</option><option>Editor</option><option>Member</option></select></label>`,
		"onlyadmin": `<label>Role <select name="role"><option selected>Administrator</option><option>Owner</option></select></label>`,
		"radio": `<fieldset><legend>Role</legend><label><input type="radio" name="role" value="Administrator" checked> Administrator</label>` +
			`<label><input type="radio" name="role" value="Viewer"> Viewer</label></fieldset>`,
		"boxes": `<fieldset><legend>Roles</legend><label><input type="checkbox" name="roles[1]" value="Administrator" checked> Administrator</label>` +
			`<label><input type="checkbox" name="roles[2]" value="Editor"> Editor</label><label><input type="checkbox" name="roles[3]" value="Viewer"> Viewer</label></fieldset>` +
			`<label><input type="checkbox" name="is_admin" value="Administrator" checked> Site admin</label>`,
		"combobox": `<label id="rl">Role</label><div role="combobox" aria-labelledby="rl" tabindex="0" onclick="document.getElementById('ro').style.display='block'">Administrator</div>` +
			`<input type="hidden" name="role" value="Administrator"><ul id="ro" role="listbox" style="display:none">` +
			`<li role="option" onclick="pick(this)">Administrator</li><li role="option" onclick="pick(this)">Member</li></ul>` +
			`<script>function pick(e){document.querySelector('[name=role]').value=e.textContent;document.querySelector('[role=combobox]').textContent=e.textContent;document.getElementById('ro').style.display='none'}</script>`,
		// Directus's: a read-only input, and a list with no roles for
		// assistive tech.
		"plain": `<div class="field"><div class="type-label">Role</div><div class="v-select"><input readonly name="role" value="Administrator" onclick="document.getElementById('ro').style.display='block'">` +
			`<div id="ro" style="display:none"><div class="list-item" onclick="pick(this)">Administrator</div><div class="list-item" onclick="pick(this)">Member</div></div></div></div>` +
			`<script>function pick(e){document.querySelector('[name=role]').value=e.textContent;document.getElementById('ro').style.display='none'}</script>`,
		// One yawast can't work: it only shows what it is.
		"stuck": `<input type="hidden" name="role" value="Administrator"><div class="who"><span>Invite as</span> <b>Administrator</b></div>`,
		"none":  "",
	}[o.role]
	form := func(email, problem string) string {
		s := `<form method="post" action="/people/invite"><h2>Invite a user</h2>`
		if problem != "" {
			s += `<p class="error">` + problem + `</p>`
		}
		s += `<label>Full name <input name="name" required></label><label>Email <input name="email" type="email" required value="` + email + `"></label>`
		if o.give == "typed" {
			s += `<label>Password <input name="password" type="password" minlength="12" required></label>`
		}
		if o.company {
			s += `<label>Cost centre <input name="cc" pattern="CC-[0-9]+" title="CC- and a number"></label>`
		}
		return s + role + `<label><input type="checkbox" name="change" value="1"> Must change password</label>` +
			`<button type="button">Cancel</button> <button>Send invitation</button></form>`
	}
	dialog := func() string {
		if o.give == "shared" {
			return `<div id="d" role="dialog" aria-label="Invite people" style="display:none"><h2>Invite people</h2><p>Anyone with the link can join.</p>` +
				`<button onclick="navigator.clipboard.writeText('` + srv.URL + `/join?invite=shared-token-0123456789')">Copy link</button></div>`
		}
		return `<div id="d" role="dialog" aria-label="Invite" style="display:none">` + form("", "") + `</div>`
	}
	passwordForm := func(action, extra string) string {
		s := `<form method="post" action="` + action + `">` + extra + `<label>New password <input name="password" type="password" autocomplete="new-password" required></label>` +
			`<p class="hint">Your password must have at least 12 characters</p><label>Repeat it <input name="again" type="password" autocomplete="new-password" required></label><button>Save</button></form>`
		if o.slow {
			// The page leaves for the next only a moment after the answer.
			s += `<script>document.querySelector('form').addEventListener('submit', async e => { e.preventDefault(); const f = e.target;
  if (f.dataset.sent) return; f.dataset.sent = 1; await fetch(f.action, {method: 'POST', body: new URLSearchParams(new FormData(f))});
  setTimeout(() => location.href = '/login', 700); })</script>`
		}
		return s
	}
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="login" placeholder="Email"><input name="password" type="password"><button>Sign in</button></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, "Welcome", `<h1>Intranet</h1><p>Accounts are by invitation.</p><a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, "Sign in", loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		u := a.users[r.FormValue("login")]
		ok := u != nil && u.active && u.password != "" && u.password == r.FormValue("password")
		sid := sessionID()
		if ok {
			who[sid] = u
		}
		a.mu.Unlock()
		if !ok {
			page(w, "Sign in", "<p>Wrong details.</p>"+loginForm)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	signedIn := func(f func(http.ResponseWriter, *http.Request, *invited)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			u := current(r)
			if u == nil {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			if u.change && r.URL.Path != "/first-password" {
				http.Redirect(w, r, "/first-password", http.StatusFound)
				return
			}
			f(w, r, u)
		}
	}
	mux.HandleFunc("GET /first-password", signedIn(func(w http.ResponseWriter, _ *http.Request, _ *invited) {
		page(w, "Choose a password", "<h1>Choose a password</h1>"+passwordForm("/first-password", ""))
	}))
	mux.HandleFunc("POST /first-password", signedIn(func(w http.ResponseWriter, r *http.Request, u *invited) {
		a.mu.Lock()
		if p := r.FormValue("password"); len(p) >= 12 && p == r.FormValue("again") && p != u.password {
			u.password, u.change = p, false
		}
		a.mu.Unlock()
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /home", signedIn(func(w http.ResponseWriter, _ *http.Request, u *invited) {
		body := nav(u) + "<h1>Hello " + u.name + "</h1>"
		if o.where == "menu" {
			body += dialog()
		}
		if o.wizard {
			body += `<button onclick="document.getElementById('z').style.display='block'">Invite user</button><div id="z" role="dialog" style="display:none"><h2>Invite user</h2>` +
				`<div class="f"><span>Project</span><div><div class="ph">Type to search</div><input role="combobox" aria-autocomplete="list"></div></div>` +
				`<label><input type="radio" name="type" checked> User</label><label><input type="radio" name="type"> Group</label>` +
				`<button onclick="document.getElementById('z').append('Please select a project')">Next</button></div>`
		}
		page(w, "Home", body)
	}))
	mux.HandleFunc("GET /people", signedIn(func(w http.ResponseWriter, _ *http.Request, u *invited) {
		if o.where == "none" || o.where == "hidden" {
			http.NotFound(w, nil)
			return
		}
		body := nav(u) + "<h1>Users</h1><ul><li>admin@example.com</li><li>carol@example.com</li></ul>"
		if o.where == "dialog" {
			body += `<button onclick="document.getElementById('d').style.display='block'">Invite people</button>` + dialog()
		} else {
			body += `<a href="/people/invite">Invite someone</a>`
		}
		page(w, "Users", body)
	}))
	mux.HandleFunc("GET /people/invite", signedIn(func(w http.ResponseWriter, _ *http.Request, u *invited) {
		if o.where == "none" {
			http.NotFound(w, nil)
			return
		}
		page(w, "Invite", nav(u)+form("", ""))
	}))
	mux.HandleFunc("GET /readers/new", signedIn(func(w http.ResponseWriter, _ *http.Request, u *invited) {
		page(w, "New member", nav(u)+`<h1>New member</h1><form method="post" action="/readers/new"><input name="email" type="email"><button>Save</button></form>`)
	}))
	mux.HandleFunc("POST /readers/new", signedIn(func(w http.ResponseWriter, r *http.Request, u *invited) {
		a.mu.Lock()
		a.decoys++
		a.mu.Unlock()
		page(w, "New member", nav(u)+`<h1>New member</h1><p class="error">Email newsletters aren't set up: a mail server is required.</p><form method="post" action="/readers/new"><input name="email" type="email" value="`+
			r.FormValue("email")+`"><button>Save</button></form>`)
	}))
	mux.HandleFunc("POST /people/invite", signedIn(func(w http.ResponseWriter, r *http.Request, by *invited) {
		email := r.FormValue("email")
		a.mu.Lock()
		a.tried++
		first := a.tried == 1
		was, exists := a.users[email]
		a.mu.Unlock()
		if o.redraw && first {
			page(w, "Invite", nav(by)+form("", ""))
			return
		}
		if o.trouble && exists && !was.active {
			a.mu.Lock()
			delete(a.users, email)
			a.mu.Unlock()
			exists = false
		} else if o.trouble && !exists {
			a.mu.Lock()
			a.users[email] = &invited{email: email}
			a.mu.Unlock()
			page(w, "Invite", nav(by)+form(email, "An unexpected error occurred: internal server error"))
			return
		}
		if o.taken && first || exists {
			page(w, "Invite", nav(by)+form(email, "That email address is already taken."))
			return
		}
		if o.company && r.FormValue("cc") == "" {
			page(w, "Invite", nav(by)+form(email, "The cost centre is required."))
			return
		}
		roles := []string{r.FormValue("role"), r.FormValue("roles[1]"), r.FormValue("roles[2]"), r.FormValue("roles[3]"), r.FormValue("is_admin")}
		roles = slices.DeleteFunc(roles, func(s string) bool { return s == "" })
		u := &invited{name: r.FormValue("name"), email: email, role: strings.Join(roles, ","), by: by.name, change: o.change}
		tok := sessionID()
		done := `<p>Invitation sent to ` + email + `</p>`
		switch o.give {
		case "typed":
			u.password, u.active = r.FormValue("password"), true
			done = "<p>User created.</p>"
		case "temp":
			u.password, u.active = "Tmp-"+tok[:12], true
			mail(email, "Your account", "<p>An account was made for you.</p><p>Temporary password: "+u.password+"</p><p><a href=\""+srv.URL+"/login\">Sign in</a></p>")
		case "tempshown":
			u.password, u.active = "Tmp-"+tok[:12], true
			done = `<p>User created.</p><label>Temporary password <input readonly value="` + u.password + `"></label>`
		case "shown":
			done = `<p>User created. Send them this link:</p><input readonly value="` + srv.URL + "/join?invite=" + tok + `">`
		default:
			mail(email, "You're invited", "<p>"+by.name+" invited you.</p><p><a href=\""+srv.URL+"/decline?invite="+tok+"\">Decline</a> <a href=\""+
				srv.URL+"/join?invite="+tok+"\">Accept the invitation</a></p><p><a href=\""+srv.URL+"/\">Intranet</a></p>")
		}
		a.mu.Lock()
		a.users[email], a.tokens[tok] = u, u
		a.sent++
		a.mu.Unlock()
		page(w, "Users", nav(by)+done)
	}))
	mux.HandleFunc("GET /decline", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		delete(a.tokens, r.URL.Query().Get("invite"))
		a.strange = append(a.strange, "declined")
		a.mu.Unlock()
		page(w, "Declined", "<p>Declined.</p>")
	})
	mux.HandleFunc("/join", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		tok := r.FormValue("invite")
		a.mu.Lock()
		u, ok := a.tokens[tok]
		a.mu.Unlock()
		if !ok {
			page(w, "Join", "<p>This invitation is no longer valid.</p>")
			return
		}
		hidden := `<input type="hidden" name="invite" value="` + tok + `">`
		p := r.FormValue("password")
		switch {
		case r.Method == http.MethodPost && p != "":
			if len(p) < 12 || p != r.FormValue("again") {
				page(w, "Join", "<p>Those don't match.</p>"+passwordForm("/join", hidden))
				return
			}
			a.mu.Lock()
			if u == nil { // the shared link: whoever signs up
				u = &invited{name: r.FormValue("name"), email: r.FormValue("email"), role: "Member", by: "link"}
				a.users[u.email] = u
				a.sent++
			} else {
				delete(a.tokens, tok)
			}
			u.password, u.active = p, true
			a.mu.Unlock()
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case u == nil:
			page(w, "Join", `<h1>Join the intranet</h1>`+passwordForm("/join", hidden+`<label>Name <input name="name"></label><label>Email <input name="email" type="email"></label>`))
		case o.accept && r.Method == http.MethodGet:
			page(w, "Join", `<h1>You're invited</h1><form method="post" action="/join">`+hidden+`<button>Accept invitation</button></form>`)
		default:
			page(w, "Join", `<h1>Welcome</h1>`+passwordForm("/join", hidden+`<p>`+u.email+`</p>`))
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, a
}

// inviteScan registers two accounts by invitation.
func inviteScan(t *testing.T, o inviteOpts, inv *authcfg.Invite, change func(*authcfg.Config)) (*authcfg.Config, *finding.Report, *inviteApp) {
	t.Helper()
	box, port := mailLab(t)
	srv, app := newInviteApp(t, box, o)
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{Count: 2, Invite: inv}, Accounts: []*authcfg.Account{
		{Name: "carol", Form: &authcfg.Form{User: "carol@example.com", Password: authcfg.NewSecret("Carol-pass-123")}},
		{Name: "admin", Role: authcfg.RoleAdmin, Form: &authcfg.Form{User: "admin@example.com", Password: authcfg.NewSecret("Admin-pass-123")}},
	}}
	if change != nil {
		change(accounts)
	}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
		recon.Root{}, auth.Login{})
	return accounts, rep, app
}

// Every way a site invites: two accounts each, made by the inviter alone,
// which sign in, and never as administrators.
func TestRegisterByInvitation(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name string
		o    inviteOpts
		inv  authcfg.Invite
		role string // the role each got ("Member" by default, "-" for none)
		by   string // who invited ("admin" by default)
	}{
		{name: "an emailed link"},
		{name: "a page to accept on, then the password", o: inviteOpts{accept: true}},
		{name: "a link shown to the inviter", o: inviteOpts{give: "shown", role: "radio"}, role: "Viewer"},
		{name: "a password the inviter types", o: inviteOpts{give: "typed", role: "boxes"}, role: "Viewer"},
		{name: "a typed password that must be changed", o: inviteOpts{give: "typed", change: true, role: "none"}, role: "-"},
		{name: "an emailed temporary password", o: inviteOpts{give: "temp"}},
		{name: "an emailed temporary password that must be changed", o: inviteOpts{give: "temp", change: true}},
		{name: "a temporary password shown to the inviter", o: inviteOpts{give: "tempshown", change: true}},
		{name: "a link for anybody, copied", o: inviteOpts{give: "shared", where: "dialog"}, by: "link"},
		{name: "a dialog, and a custom role control", o: inviteOpts{where: "dialog", role: "combobox"}},
		{name: "a role control without a word for it", o: inviteOpts{role: "plain"}},
		{name: "a server's error, the account made", o: inviteOpts{trouble: true}},
		{name: "a form drawn again, blank, as it's filled", o: inviteOpts{redraw: true}},
		{name: "a menu's item", o: inviteOpts{where: "menu"}},
		{name: "a page no link leads to", o: inviteOpts{where: "hidden"}, inv: authcfg.Invite{URL: "/people/invite"}},
		{name: "another user, and the role asked for", inv: authcfg.Invite{By: "carol", Role: "editor"}, role: "Editor", by: "carol"},
		{name: "an address taken", o: inviteOpts{taken: true}},
		{name: "a form for a newsletter's readers first", o: inviteOpts{decoy: true}},
		{name: "a wizard that asks for a project first", o: inviteOpts{wizard: true}},
		{name: "a page slow to leave its form", o: inviteOpts{slow: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inv := tt.inv
			accounts, rep, app := inviteScan(t, tt.o, &inv, nil)
			var made []*authcfg.Account
			for _, a := range accounts.Accounts {
				if a.Registered {
					made = append(made, a)
				}
			}
			if len(made) != 2 {
				t.Fatalf("registered %d, invitations %d\nnotes: %s", len(made), app.sent, notes(rep))
			}
			app.mu.Lock()
			defer app.mu.Unlock()
			if app.sent != 2 || len(app.strange) > 0 {
				t.Errorf("invitations: %d, %v", app.sent, app.strange)
			}
			if len(app.users) != 4 { // those given, and the two
				t.Errorf("%d accounts on the site", len(app.users))
			}
			wantRole, wantBy := tt.role, tt.by
			if wantRole == "" {
				wantRole = "Member"
			}
			if wantBy == "" {
				wantBy = "admin"
			}
			for _, a := range made {
				u := app.users[a.EmailOf()]
				if u == nil || !u.active || u.change || u.password != a.Password() {
					t.Fatalf("%s: %+v", a.EmailOf(), u)
				}
				if u.role != strings.Trim(wantRole, "-") || u.by != wantBy {
					t.Errorf("%s: role %q by %q, want %q by %q", u.email, u.role, u.by, wantRole, wantBy)
				}
				if strings.Contains(fmt.Sprint(rep), a.Password()) {
					t.Error("a password is in the report")
				}
			}
			if !strings.Contains(notes(rep), "invited by ") {
				t.Errorf("notes: %s", notes(rep))
			}
			// The scan stays signed in as the first account given.
			if s := enginetest.Observations(rep, "auth.session"); len(s) != 1 || s[0].Data["account"] != "carol" {
				t.Errorf("session: %+v", s)
			}
		})
	}
}

// Sites where no account can be made: nothing is, and the scan says why.
func TestInvitationRefused(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name   string
		o      inviteOpts
		inv    authcfg.Invite
		change func(*authcfg.Config)
		want   string
	}{
		{name: "only an administrator's role", o: inviteOpts{role: "onlyadmin"}, want: "set register.invite.role"},
		{name: "an administrator's role that can't be changed", o: inviteOpts{role: "stuck"}, want: "would make the account Administrator"},
		{name: "no such role", inv: authcfg.Invite{Role: "Auditor"}, want: "no role Auditor"},
		{name: "a field yawast doesn't know", o: inviteOpts{company: true}, want: "cost centre is required"},
		{name: "no form", o: inviteOpts{where: "none"}, want: "set register.invite.url"},
		{name: "an inviter not among the scan's accounts", inv: authcfg.Invite{By: "dave"}, want: `"dave" isn't one of the scan's accounts`},
		{name: "an inviter who doesn't sign in", change: func(c *authcfg.Config) { c.Accounts[1].Form.Password = authcfg.NewSecret("wrong") },
			want: "admin, who invites, didn't sign in"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inv := tt.inv
			accounts, rep, app := inviteScan(t, tt.o, &inv, tt.change)
			if len(accounts.Accounts) != 2 || app.sent != 0 {
				t.Errorf("accounts %d, invitations %d", len(accounts.Accounts), app.sent)
			}
			if !strings.Contains(notes(rep), tt.want) {
				t.Errorf("want %q in the notes: %s", tt.want, notes(rep))
			}
		})
	}
}

// A field given in register.fields is filled in on the invitation form.
func TestInvitationFields(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, name := range []string{"cc", "Cost Centre"} { // its name, or its label
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			accounts, rep, app := inviteScan(t, inviteOpts{company: true}, &authcfg.Invite{}, func(c *authcfg.Config) {
				c.Register.Fields = map[string]string{name: "CC-42"}
			})
			if len(accounts.Accounts) != 4 || app.sent != 2 {
				t.Fatalf("accounts %d, invitations %d\nnotes: %s", len(accounts.Accounts), app.sent, notes(rep))
			}
		})
	}
}
