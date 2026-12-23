package auth_test

import (
	"bytes"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// lifeOpts are how lifeApp handles an account's start and end.
type lifeOpts struct {
	enumerates    bool // signing up with a registered address says it's taken
	flaky         bool // every other sign-up fails with an error of the site's own (Nextcloud's on SQLite under load)
	caseFold      bool // addresses are compared without case (sound; otherwise SCAN@X is another account)
	nameField     bool // the sign-up form asks for a name, which the confirmation email greets
	rawName       bool // ... unescaped
	newConfirm    bool // a changed address takes effect once a link sent to it is followed (sound)
	unconfirmedOK bool // an account signs in before its address is confirmed
	counter       bool // activation tokens count up (otherwise random)
	singleUse     bool // an activation link works once
	lateUse       bool // the first opening doesn't use the link up (its page is left before it submits itself)
	mailPass      bool // the confirmation email repeats the password
	endSessions   bool // deleting the account ends its sessions
	noDelete      bool // no way to delete the account
	signInLink    bool // the activation link signs in, every time
	madePass      bool // sign up by email alone; the site emails a short password it made
	// The administration (admin@notes.example): a user list with search,
	// and each user's page.
	revoke      string // the user's page's "Revoke sessions": "ends", "broken" (ends nothing), or "" (none)
	lockEnds    bool   // locking a user ends its sessions
	adminSetsPW bool   // the user's page has a field where the administrator sets its password
	emailNotice bool   // changing the account's address emails the old one
	// adminRowOnly: the user list's rows hold the actions, in a menu, and
	// there's no page per user (Nextcloud's).
	adminRowOnly bool
	// A password change form on the settings page (current, new, again).
	pwChange     bool
	blocklist    bool // the change refuses common passwords
	pwEndsOthers bool // a change ends the account's other sessions
	pwOffer      bool // the form offers to sign out other sessions (unticked)
	// A list of the account's sessions, each with Revoke.
	sessionList  bool
	revokeAsks   bool // revoking asks for the password first
	revokeBroken bool // revoking does nothing
}

// lifeAdmin is lifeApp's administrator.
const (
	lifeAdmin   = "admin@notes.example"
	lifeAdminPW = "Admin-pass-12345"
)

// lifeApp lets anyone sign up (email and password), confirms the address
// by an emailed link, and lets a signed-in user delete the account from
// its settings: a link to a page that asks to type DELETE and the
// password.
type lifeApp struct {
	mu          sync.Mutex
	users       map[string]*lifeUser // by email
	tokens      map[string]*lifeUser
	sessions    map[string]*lifeUser
	next        int
	deleted     int
	signupPosts int
	// pendingEmail holds address changes waiting for their link: old, new.
	pendingEmail map[string][2]string
}

type lifeUser struct {
	opened          int // how often its activation link was
	email, password string
	active, gone    bool
	id              int
	admin           bool
}

func newLifeApp(t *testing.T, box *imapmemserver.User, o lifeOpts) (*httptest.Server, *lifeApp) {
	t.Helper()
	a := &lifeApp{users: map[string]*lifeUser{}, tokens: map[string]*lifeUser{}, sessions: map[string]*lifeUser{}, next: 1000,
		pendingEmail: map[string][2]string{}}
	a.users[lifeAdmin] = &lifeUser{email: lifeAdmin, password: lifeAdminPW, active: true, id: 1, admin: true}
	var srv *httptest.Server
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	current := func(r *http.Request) *lifeUser {
		c, err := r.Cookie("sid")
		if err != nil {
			return nil
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.sessions[c.Value]
	}
	nameInput := ""
	if o.nameField {
		nameInput = `<label>Name <input name="name" autocomplete="name"></label>`
	}
	signupForm := `<h1>Create your account</h1><form method="post" action="/signup">` + nameInput + `<label>Email <input name="email" type="email" required></label>` +
		`<label>Password <input name="password" type="password" required></label><button>Create account</button></form>`
	key := func(email string) string {
		if o.caseFold {
			return strings.ToLower(email)
		}
		return email
	}
	if o.madePass {
		signupForm = `<h1>Create your account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email" required></label>` +
			`<button>Create account</button></form>`
	}
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="email" placeholder="Email"><input name="password" type="password"><button>Sign in</button></form><a href="/signup">Create an account</a>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Notes</h1><a href="/login">Sign in</a> <a href="/signup">Sign up</a>`)
	})
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) { page(w, signupForm) })
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		email, pw := r.FormValue("email"), r.FormValue("password")
		if o.madePass {
			pw = "k3x9q2"
		}
		if email == "" || pw == "" {
			page(w, "<p>Please fill in every field.</p>"+signupForm)
			return
		}
		a.mu.Lock()
		if o.flaky {
			a.signupPosts++
			if a.signupPosts%2 == 1 {
				a.mu.Unlock()
				page(w, "<p>Unable to set user email: An exception occurred while executing a query: SQLSTATE[HY000]: General error: 5 database is locked</p>"+signupForm)
				return
			}
		}
		if a.users[key(email)] != nil {
			a.mu.Unlock()
			if o.enumerates {
				page(w, "<p>That email is already registered.</p>"+signupForm)
			} else {
				page(w, "<h1>Almost done</h1><p>Check your email to confirm your account.</p>")
			}
			return
		}
		u := &lifeUser{email: email, password: pw, id: a.next + 1}
		a.users[key(email)] = u
		a.next++
		tok := sessionID()
		if o.counter {
			tok = fmt.Sprintf("act%08d", a.next)
		}
		a.tokens[tok] = u
		a.mu.Unlock()
		extra := ""
		if name := r.FormValue("name"); o.nameField && name != "" {
			if !o.rawName {
				name = html.EscapeString(name)
			}
			extra += "<p>Hello " + name + ",</p>"
		}
		if o.mailPass || o.madePass {
			extra = "<p>Your password is: " + pw + "</p>"
		}
		msg := "From: Notes <no-reply@notes.example>\r\nTo: " + email + "\r\nSubject: Confirm your email\r\nDate: " + time.Now().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/html\r\n\r\n<p>Welcome! <a href=\"" + srv.URL + "/confirm?t=" + tok + "\">Confirm your email address</a></p>" + extra + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
		page(w, "<h1>Almost done</h1><p>Check your email to confirm your account.</p>")
	})
	mux.HandleFunc("GET /confirm", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		tok := r.URL.Query().Get("t")
		u := a.tokens[tok]
		used := u != nil && u.active
		if u != nil && o.lateUse {
			used = u.opened > 1
			u.opened++
		}
		if u != nil {
			u.active = true
		}
		a.mu.Unlock()
		switch {
		case u == nil:
			page(w, "<p>That link isn't valid.</p>")
		case used && o.singleUse:
			page(w, "<p>That link isn't valid anymore.</p>")
		case o.signInLink:
			sid := sessionID()
			a.mu.Lock()
			a.sessions[sid] = u
			a.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			http.Redirect(w, r, "/notes", http.StatusSeeOther)
		default:
			page(w, `<p>Your email is confirmed. <a href="/login">Sign in</a></p>`)
		}
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		u := a.users[key(r.FormValue("email"))]
		a.mu.Unlock()
		if u == nil || u.gone || u.password != r.FormValue("password") || (!u.active && !o.unconfirmedOK) {
			page(w, "<p>Wrong details, or the email isn't confirmed.</p>"+loginForm)
			return
		}
		sid := sessionID()
		a.mu.Lock()
		a.sessions[sid] = u
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/notes", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /notes", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, `<nav>Signed in as `+u.email+` <a href="/settings">Settings</a></nav><h1>Your notes</h1><p>None yet.</p>`)
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		del := `<h2>Danger zone</h2><a href="/settings/delete">Delete account</a>`
		if o.noDelete {
			del = ""
		}
		pw := ""
		if o.pwChange {
			pw = `<h2>Password</h2><form method="post" action="/settings/password"><label>Current password <input type="password" name="old" autocomplete="current-password"></label>` +
				`<label>New password <input type="password" name="new" autocomplete="new-password"></label><label>Confirm new password <input type="password" name="new2" autocomplete="new-password"></label>`
			if o.pwOffer {
				pw += `<label><input type="checkbox" name="others"> Sign out of all other sessions</label>` //nolint:gosec // markup, not a credential
			}
			pw += `<button>Change password</button></form>`
		}
		page(w, `<h1>Settings</h1><form method="post" action="/settings/email"><label>Email <input type="email" name="email" value="`+u.email+`"></label>`+
			`<label>Current password <input type="password" name="current"></label><button>Save</button></form>`+pw+del)
	})
	mux.HandleFunc("POST /settings/email", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		addr := r.FormValue("email")
		if r.FormValue("current") != u.password || addr == "" {
			page(w, "<p>Your current password is needed.</p>")
			return
		}
		a.mu.Lock()
		old := u.email
		if o.newConfirm {
			tok := sessionID()
			a.pendingEmail[tok] = [2]string{old, addr}
			a.mu.Unlock()
			msg := "From: Notes <no-reply@notes.example>\r\nTo: " + addr + "\r\nSubject: Confirm your new email address\r\nDate: " + time.Now().Format(time.RFC1123Z) +
				"\r\nContent-Type: text/html\r\n\r\n<p><a href=\"" + srv.URL + "/settings/email/confirm?t=" + tok + "\">Confirm this address</a></p>\r\n"
			if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
				t.Error(err)
			}
			page(w, "<p>Saved. Check your new email address for a link to confirm it.</p>")
			return
		}
		delete(a.users, key(old))
		u.email = addr
		a.users[key(addr)] = u
		a.mu.Unlock()
		if o.emailNotice {
			msg := "From: Notes <no-reply@notes.example>\r\nTo: " + old + "\r\nSubject: Your email address was changed\r\nDate: " + time.Now().Format(time.RFC1123Z) +
				"\r\nContent-Type: text/plain\r\n\r\nYour account's email address was changed. Not you? Contact us.\r\n"
			if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
				t.Error(err)
			}
		}
		page(w, "<p>Saved.</p>")
	})
	mux.HandleFunc("GET /settings/email/confirm", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		p, ok := a.pendingEmail[r.URL.Query().Get("t")]
		delete(a.pendingEmail, r.URL.Query().Get("t"))
		u := a.users[key(p[0])]
		if ok && u != nil {
			delete(a.users, key(p[0]))
			u.email = p[1]
			a.users[key(p[1])] = u
		}
		a.mu.Unlock()
		if !ok || u == nil {
			page(w, "<p>That link isn't valid.</p>")
			return
		}
		if o.emailNotice {
			msg := "From: Notes <no-reply@notes.example>\r\nTo: " + p[0] + "\r\nSubject: Your email address was changed\r\nDate: " + time.Now().Format(time.RFC1123Z) +
				"\r\nContent-Type: text/plain\r\n\r\nYour account's email address was changed. Not you? Contact us.\r\n"
			if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
				t.Error(err)
			}
		}
		page(w, "<p>Your new email address is confirmed.</p>")
	})
	mux.HandleFunc("POST /settings/password", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil || !o.pwChange {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next := r.FormValue("new")
		common := map[string]bool{"Password1234567!": true, "P@ssw0rd12345678": true, "Password123!": true, "P@ssw0rd123": true}
		switch {
		case r.FormValue("old") != u.password:
			page(w, "<p>Your current password is wrong.</p>")
			return
		case next == "" || next != r.FormValue("new2"):
			page(w, "<p>The passwords don't match.</p>")
			return
		case o.blocklist && common[next]:
			page(w, "<p>That password is too common.</p>")
			return
		}
		c, _ := r.Cookie("sid")
		a.mu.Lock()
		u.password = next
		if o.pwEndsOthers || r.FormValue("others") != "" {
			for sid, su := range a.sessions {
				if su == u && sid != c.Value {
					delete(a.sessions, sid)
				}
			}
		}
		a.mu.Unlock()
		page(w, "<p>Your password was changed.</p>")
	})
	mux.HandleFunc("GET /settings/sessions", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil || !o.sessionList {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		c, _ := r.Cookie("sid")
		a.mu.Lock()
		var sids []string
		for sid, su := range a.sessions {
			if su == u {
				sids = append(sids, sid)
			}
		}
		a.mu.Unlock()
		sort.Strings(sids)
		body := `<h1>Active sessions</h1><p>Where you're signed in.</p><ul>`
		for i, sid := range sids {
			if sid == c.Value {
				body += `<li class="session">Chrome on Linux · 127.0.0.1 · This device</li>`
				continue
			}
			body += fmt.Sprintf(`<li class="session">Chrome on Linux · 127.0.0.1 · last active today <form method="post" action="/settings/sessions/revoke">`+
				`<input type="hidden" name="n" value="%d"><button>Revoke</button></form></li>`, i)
		}
		page(w, body+`</ul>`)
	})
	mux.HandleFunc("POST /settings/sessions/revoke", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil || !o.sessionList {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if o.revokeAsks && r.FormValue("password") != u.password {
			page(w, `<h1>Confirm it's you</h1><form method="post" action="/settings/sessions/revoke"><input type="hidden" name="n" value="`+
				html.EscapeString(r.FormValue("n"))+`"><label>Password <input type="password" name="password"></label><button>Confirm</button></form>`)
			return
		}
		a.mu.Lock()
		var sids []string
		for sid, su := range a.sessions {
			if su == u {
				sids = append(sids, sid)
			}
		}
		sort.Strings(sids)
		if i, err := strconv.Atoi(r.FormValue("n")); err == nil && i >= 0 && i < len(sids) && !o.revokeBroken {
			delete(a.sessions, sids[i])
		}
		a.mu.Unlock()
		http.Redirect(w, r, "/settings/sessions", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /settings/delete", func(w http.ResponseWriter, r *http.Request) {
		if current(r) == nil || o.noDelete {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, `<h1>Delete your account</h1><form method="post" action="/settings/delete"><p>This can't be undone. Type DELETE to confirm.</p>`+
			`<input name="phrase" required><label>Password <input name="password" type="password" required></label>`+
			`<button type="button" onclick="history.back()">Cancel</button><button>Permanently delete</button></form>`)
	})
	mux.HandleFunc("POST /settings/delete", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil || o.noDelete {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if r.FormValue("phrase") != "DELETE" || r.FormValue("password") != u.password {
			page(w, "<p>Type DELETE and your password to confirm.</p>")
			return
		}
		a.mu.Lock()
		u.gone = true
		a.deleted++
		if o.endSessions {
			for k, v := range a.sessions {
				if v == u {
					delete(a.sessions, k)
				}
			}
		}
		a.mu.Unlock()
		page(w, "<p>Your account has been deleted. Sorry to see you go.</p>")
	})
	endSessions := func(u *lifeUser) {
		for k, v := range a.sessions {
			if v == u {
				delete(a.sessions, k)
			}
		}
	}
	byID := func(r *http.Request) *lifeUser {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, u := range a.users {
			if fmt.Sprint(u.id) == r.PathValue("id") && !u.admin {
				return u
			}
		}
		return nil
	}
	adminOnly := func(w http.ResponseWriter, r *http.Request) bool {
		if u := current(r); u == nil || !u.admin {
			http.Redirect(w, r, "/login", http.StatusFound)
			return false
		}
		return true
	}
	header := `<header>` + lifeAdmin + ` <a href="/logout">Sign out</a></header>`
	mux.HandleFunc("GET /admin/users", func(w http.ResponseWriter, r *http.Request) {
		if !adminOnly(w, r) {
			return
		}
		q := r.URL.Query().Get("q")
		var rows strings.Builder
		a.mu.Lock()
		for _, u := range a.users {
			if !u.admin && (q == "" || strings.Contains(u.email, q)) {
				if o.adminRowOnly {
					fmt.Fprintf(&rows, `<tr><td>%s</td><td><button aria-haspopup="menu" onclick="this.nextElementSibling.hidden = false">Actions</button>`+
						`<div role="menu" hidden><form method="post" action="/admin/users/%d/lock"><button role="menuitem">Disable account</button></form></div></td></tr>`, u.email, u.id)
				} else {
					fmt.Fprintf(&rows, `<tr><td>%s</td><td><a href="/admin/users/%d">Edit</a></td></tr>`, u.email, u.id)
				}
			}
		}
		a.mu.Unlock()
		page(w, header+`<h1>Users</h1><form method="get"><input name="q" placeholder="Search users"><button>Search</button></form><table>`+rows.String()+`</table>`)
	})
	mux.HandleFunc("GET /admin/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := byID(r)
		if !adminOnly(w, r) || u == nil {
			return
		}
		rev := ""
		if o.revoke != "" {
			rev = fmt.Sprintf(`<form method="post" action="/admin/users/%d/revoke"><button>Revoke sessions</button></form>`, u.id)
		}
		pw := ""
		if o.adminSetsPW {
			pw = `<form method="post" action="#"><label>New password <input type="password" name="pw"></label><button>Set password</button></form>` //nolint:gosec // a test page's form, not a credential
		}
		page(w, header+fmt.Sprintf(`<h1>User</h1><p>Email: %s</p>%s%s<form method="post" action="/admin/users/%d/lock" onsubmit="return confirm('Lock?')"><button>Lock user</button></form>`, u.email, pw, rev, u.id))
	})
	mux.HandleFunc("POST /admin/users/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		u := byID(r)
		if !adminOnly(w, r) || u == nil {
			return
		}
		if o.revoke == "ends" {
			a.mu.Lock()
			endSessions(u)
			a.mu.Unlock()
		}
		http.Redirect(w, r, fmt.Sprintf("/admin/users/%d", u.id), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /admin/users/{id}/lock", func(w http.ResponseWriter, r *http.Request) {
		u := byID(r)
		if !adminOnly(w, r) || u == nil {
			return
		}
		a.mu.Lock()
		u.gone = true
		if o.lockEnds {
			endSessions(u)
		}
		a.mu.Unlock()
		http.Redirect(w, r, fmt.Sprintf("/admin/users/%d", u.id), http.StatusSeeOther)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, a
}

func lifecycleScan(t *testing.T, target string, port int) *finding.Report {
	t.Helper()
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{Count: 1}}
	return enginetest.RunWith(t, target, engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 10}, auth.AccountLifecycle{})
}

func TestAccountLifecycle(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	cases := []struct {
		name    string
		o       lifeOpts
		want    []string
		deleted int
		watch   []string // rules looked at besides the usual ones (reported by every case the fake leaves open)
	}{
		{"weak", lifeOpts{counter: true, mailPass: true},
			[]string{"auth.activation.reusable", "auth.activation.weak-token", "auth.email-change.no-notification", "auth.password.emailed", "auth.session.kept-after-delete"}, 1, nil},
		{"good", lifeOpts{singleUse: true, endSessions: true, emailNotice: true}, nil, 1, nil},
		{"the first use is late", lifeOpts{singleUse: true, lateUse: true, endSessions: true, emailNotice: true}, nil, 1, nil},
		{"no deletion", lifeOpts{singleUse: true, noDelete: true, emailNotice: true}, nil, 0, nil},
		{"link signs in again", lifeOpts{signInLink: true, endSessions: true, emailNotice: true}, []string{"auth.activation.login-reusable"}, 1, nil},
		{"password made and emailed", lifeOpts{madePass: true, singleUse: true, endSessions: true, emailNotice: true},
			[]string{"auth.initial-password.reusable", "auth.initial-password.weak"}, 1, nil},
		{"password change: common taken, sessions kept", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, pwChange: true},
			[]string{"auth.password-change.common-accepted", "auth.password-change.sessions-kept"}, 1, nil},
		{"password change: sound", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, pwChange: true, blocklist: true, pwEndsOthers: true}, nil, 1, nil},
		{"sessions: ended without the password", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, sessionList: true},
			[]string{"auth.session.end-without-reauth"}, 1, nil},
		{"sessions: the password asked", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, sessionList: true, revokeAsks: true}, nil, 1, nil},
		{"sessions: revoking does nothing", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, sessionList: true, revokeBroken: true},
			[]string{"auth.session.end-ineffective"}, 1, nil},
		{"password change: offers to end others", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, pwChange: true, blocklist: true, pwOffer: true}, nil, 1, nil},
		{"sign-up names a registered address", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, enumerates: true},
			[]string{"auth.user-enum.registration"}, 1, nil},
		{"sign-up names a registered address, the site failing every other sign-up", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, enumerates: true, flaky: true},
			[]string{"auth.user-enum.registration"}, 1, nil},
		{"signs in unconfirmed", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, unconfirmedOK: true},
			[]string{"auth.registration.unverified-sign-in"}, 1, nil},
		{"email change: taken at once", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, caseFold: true},
			[]string{"auth.email-change.unconfirmed"}, 1, []string{"auth.email-change.unconfirmed"}},
		{"email change: confirmed first", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, caseFold: true, newConfirm: true},
			nil, 1, []string{"auth.email-change.unconfirmed"}},
		{"sign-up: another case is another account", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, enumerates: true},
			[]string{"auth.registration.case-duplicate", "auth.user-enum.registration"}, 1, []string{"auth.registration.case-duplicate"}},
		{"sign-up: case folded", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, enumerates: true, caseFold: true},
			[]string{"auth.user-enum.registration"}, 1, []string{"auth.registration.case-duplicate"}},
		{"sign-up: the name in the email, raw", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, caseFold: true, nameField: true, rawName: true},
			[]string{"auth.registration.email-markup"}, 1, []string{"auth.registration.email-markup"}},
		{"sign-up: the name in the email, escaped", lifeOpts{singleUse: true, endSessions: true, emailNotice: true, caseFold: true, nameField: true},
			nil, 1, []string{"auth.registration.email-markup"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv, app := newLifeApp(t, box, c.o)
			rep := lifecycleScan(t, srv.URL+"/", port)
			var got []string
			for _, id := range enginetest.RuleIDs(rep) {
				if strings.HasPrefix(id, "auth.activation.") || strings.HasPrefix(id, "auth.initial-password.") ||
					id == "auth.password.emailed" || id == "auth.session.kept-after-delete" || id == "auth.email-change.no-notification" ||
					strings.HasPrefix(id, "auth.password-change.") || strings.HasPrefix(id, "auth.session.end-") ||
					id == "auth.user-enum.registration" || id == "auth.registration.unverified-sign-in" || slices.Contains(c.watch, id) {
					got = append(got, id)
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("rules %v, want %v\nnotes: %s", got, c.want, notes(rep))
			}
			if c.o.sessionList && strings.Contains(notes(rep), "ending a session from the account's list not") {
				t.Errorf("ending a session wasn't tested: %s", notes(rep))
			}
			if c.o.pwChange && strings.Contains(notes(rep), "changing the password not tested") {
				t.Errorf("the password change wasn't tested: %s", notes(rep))
			}
			app.mu.Lock()
			deleted := app.deleted
			app.mu.Unlock()
			if deleted != c.deleted {
				t.Errorf("%d accounts deleted, want %d\nnotes: %s", deleted, c.deleted, notes(rep))
			}
			// The scan's own account is never the one deleted.
			for _, a := range enginetest.Observations(rep, "auth.session") {
				app.mu.Lock()
				u := app.users[a.Data["user"]]
				app.mu.Unlock()
				if u == nil || u.gone {
					t.Errorf("the scan's account %s was deleted", a.Data["user"])
				}
			}
		})
	}
}
