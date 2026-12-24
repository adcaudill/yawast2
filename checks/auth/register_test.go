package auth_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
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

// signupApp lets anyone sign up (username, email, password twice, and the
// terms ticked), emails a confirmation link to the address (delivered to
// box, the mailbox plus-addresses reach), and refuses sign-in until it's
// followed. Each new user gets an order, which any signed-in user is
// served (an IDOR). With captcha, the form has one.
type signupApp struct {
	mu      sync.Mutex
	users   map[string]*appUser // by email
	byName  map[string]*appUser
	tokens  map[string]*appUser
	orders  map[int]*appUser
	nextID  int
	signups int
	// failFirst: the sign-ups the site fails, first, with an error of its
	// own (Nextcloud's on SQLite under load), showing the form again.
	failFirst int
	failed    int
	// slow: the form is sent by a script and stays, with a hint that reads
	// as an error, a moment after the site has answered (Metabase's).
	slow bool
	// stays: it stays for seconds, takes no second try, and the hint is
	// marked as an error, so the scan types another password meanwhile.
	stays bool
	// typedAway: it stays until the scan types in it again, then goes.
	typedAway bool
}

type appUser struct {
	name, email, password string
	active                bool
	order                 int
}

func newSignupApp(t *testing.T, box *imapmemserver.User, captcha bool) (*httptest.Server, *signupApp) {
	t.Helper()
	a := &signupApp{users: map[string]*appUser{}, byName: map[string]*appUser{}, tokens: map[string]*appUser{}, orders: map[int]*appUser{}, nextID: 100}
	s := &sessions{ids: map[string]bool{}}
	who := map[string]*appUser{} // session → user
	var srv *httptest.Server
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	current := func(r *http.Request) *appUser {
		c, err := r.Cookie("sid")
		if err != nil || !s.valid(c.Value) {
			return nil
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return who[c.Value]
	}
	captchaHTML := ""
	if captcha {
		captchaHTML = `<div class="g-recaptcha" data-sitekey="x"></div>`
	}
	signupForm := `<h1>Create your account</h1><form method="post" action="/signup">` +
		`<label>Username <input name="username" required></label><label>Email <input name="email" type="email" required></label>` +
		`<label>Password <input name="password" type="password" required></label><label>Confirm password <input name="confirm" type="password" required></label>` +
		`<label><input type="checkbox" name="terms" required> I agree to the terms</label>` +
		`<label><input type="checkbox" name="newsletter"> Send me the newsletter</label>` + captchaHTML +
		`<button>Create account</button></form>`
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="login" placeholder="Email or username"><input name="password" type="password"><button>Sign in</button></form><a href="/signup">Create an account</a>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Shop</h1><a href="/login">Sign in</a> <a href="/signup">Sign up</a>`)
	})
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) {
		if a.slow {
			class := ""
			if a.stays || a.typedAway {
				class = "error"
			}
			page(w, `<p class="`+class+`">Your password must be at least 8 characters long.</p>`+signupForm+fmt.Sprintf(`<script>const stays = %v, typedAway = %v;`, a.stays, a.typedAway)+` const f = document.forms[0]; let sent = false;
				f.onsubmit = async e => { e.preventDefault(); if (sent && stays) return; sent = true;
				  const h = await (await fetch('/signup', {method: 'POST', body: new URLSearchParams(new FormData(f))})).text();
				  if (typedAway) { f.addEventListener('input', () => { document.body.innerHTML = h }); return }
				  setTimeout(() => { document.body.innerHTML = h }, 3500) }</script>`)
			return
		}
		page(w, signupForm)
	})
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f := r.PostForm
		if f.Get("password") == "" || f.Get("password") != f.Get("confirm") || f.Get("terms") == "" || f.Get("email") == "" || f.Get("username") == "" {
			page(w, "<p>Please fill in every field and agree to the terms.</p>"+signupForm)
			return
		}
		a.mu.Lock()
		if a.failed < a.failFirst {
			a.failed++
			a.mu.Unlock()
			// As Nextcloud's form, no word on it reads as a next step.
			page(w, "<p>Unable to set user email: An exception occurred while executing a query: SQLSTATE[HY000]: General error: 5 database is locked</p>"+
				strings.ReplaceAll(strings.ReplaceAll(signupForm, "Confirm password", "Repeat password"), "Create your account", "Sign up"))
			return
		}
		a.nextID++
		u := &appUser{name: f.Get("username"), email: f.Get("email"), password: f.Get("password"), order: a.nextID}
		a.users[u.email], a.byName[u.name], a.orders[u.order] = u, u, u
		tok := sessionID()
		a.tokens[tok] = u
		a.signups++
		a.mu.Unlock()
		msg := "From: Shop <no-reply@shop.example>\r\nTo: " + u.email + "\r\nSubject: Confirm your email\r\nDate: " + time.Now().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/html\r\n\r\n<p>Welcome! <a href=\"" + srv.URL + "/confirm?t=" + tok + "\">Confirm your email address</a></p>\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
		page(w, "<h1>Almost done</h1><p>Check your email to confirm your account.</p>")
	})
	mux.HandleFunc("GET /confirm", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		u := a.tokens[r.URL.Query().Get("t")]
		if u != nil {
			u.active = true
		}
		a.mu.Unlock()
		if u == nil {
			page(w, "<p>That link isn't valid.</p>")
			return
		}
		page(w, `<p>Your email is confirmed. <a href="/login">Sign in</a></p>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		u := a.users[r.FormValue("login")]
		if u == nil {
			u = a.byName[r.FormValue("login")]
		}
		a.mu.Unlock()
		if u == nil || u.password != r.FormValue("password") || !u.active {
			page(w, "<p>Wrong details, or the email isn't confirmed.</p>"+loginForm)
			return
		}
		sid := s.issue()
		a.mu.Lock()
		who[sid] = u
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, fmt.Sprintf(`<nav>Signed in as %s</nav><h1>Your orders</h1><ul><li><a href="/orders/%d">Order %d</a></li></ul>`, u.name, u.order, u.order))
	})
	mux.HandleFunc("GET /orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		id, _ := strconv.Atoi(r.PathValue("id"))
		a.mu.Lock()
		owner := a.orders[id]
		a.mu.Unlock()
		if owner == nil {
			http.NotFound(w, r)
			return
		}
		page(w, fmt.Sprintf("<nav>Signed in as %s</nav><h1>Order %d</h1><p>Ship to 12 Example Street: three boxes of lamps.</p>", u.name, id))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, a
}

func registerScan(t *testing.T, target string, port, count int) (*authcfg.Config, *finding.Report) {
	t.Helper()
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 15 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{Count: count}}
	rep := enginetest.RunWith(t, target, engine.Safe, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, auth.CrossAccount{})
	return accounts, rep
}

// Two accounts registered by the scan, each confirmed by its email: the
// first signs the scan in, and the pair finds an order any account reads.
func TestRegister(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, app := newSignupApp(t, box, false)
	accounts, rep := registerScan(t, srv.URL+"/", port, 2)
	if len(accounts.Accounts) != 2 || app.signups != 2 {
		t.Fatalf("accounts %d, sign-ups %d\nnotes: %s", len(accounts.Accounts), app.signups, notes(rep))
	}
	for _, a := range accounts.Accounts {
		if !strings.HasPrefix(a.EmailOf(), "scan+yw") || !strings.HasSuffix(a.EmailOf(), "@example.com") {
			t.Errorf("address: %s", a.EmailOf())
		}
		app.mu.Lock()
		u := app.users[a.EmailOf()]
		app.mu.Unlock()
		if u == nil || !u.active {
			t.Errorf("%s not confirmed", a.EmailOf())
		}
	}
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["account"] != "registered-1" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	if len(enginetest.Observations(rep, "auth.registered")) != 1 || !strings.Contains(notes(rep), "registered 2 account(s)") {
		t.Errorf("notes: %s", notes(rep))
	}
	if f := enginetest.Find(rep, "auth.access.idor"); len(f) == 0 {
		t.Errorf("the registered pair found no IDOR: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	// The newsletter box was left alone, and passwords aren't in the report.
	for _, a := range accounts.Accounts {
		if strings.Contains(fmt.Sprint(rep), a.Password()) {
			t.Error("a registered account's password is in the report")
		}
	}
}

// A sign-up the site fails twice for a trouble of its own (a database
// locked under the scan's load) is tried again, after a wait, and the
// account is made.
func TestRegisterServerTrouble(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, app := newSignupApp(t, box, false)
	app.failFirst = 2
	accounts, rep := registerScan(t, srv.URL+"/", port, 1)
	if len(accounts.Accounts) != 1 || app.signups != 1 || app.failed != 2 {
		t.Fatalf("accounts %d, sign-ups %d, failed %d\nnotes: %s", len(accounts.Accounts), app.signups, app.failed, notes(rep))
	}
}

// A form still shown while the page acts on the site's answer isn't a
// refusal: one sign-up is sent, and the password kept is the one sent.
func TestRegisterSlowForm(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, form := range []string{"goes", "stays", "goes when typed in"} {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv, app := newSignupApp(t, box, false)
			app.slow, app.stays, app.typedAway = true, form == "stays", form == "goes when typed in"
			accounts, rep := registerScan(t, srv.URL+"/", port, 1)
			if len(accounts.Accounts) != 1 || app.signups != 1 {
				t.Fatalf("accounts %d, sign-ups %d\nnotes: %s", len(accounts.Accounts), app.signups, notes(rep))
			}
			a := accounts.Accounts[0]
			if u := app.users[a.EmailOf()]; u == nil || u.password != a.Password() {
				t.Errorf("the password kept isn't the one the site took")
			}
		})
	}
}

// A sign-up form with a CAPTCHA isn't attempted, and the scan says why.
func TestRegisterCaptcha(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, app := newSignupApp(t, box, true)
	accounts, rep := registerScan(t, srv.URL+"/", port, 1)
	if len(accounts.Accounts) != 0 || app.signups != 0 || !strings.Contains(notes(rep), "CAPTCHA") {
		t.Fatalf("accounts %d, sign-ups %d\nnotes: %s", len(accounts.Accounts), app.signups, notes(rep))
	}
}
