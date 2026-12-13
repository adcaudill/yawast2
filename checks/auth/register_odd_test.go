package auth_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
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

// oddOpts are the odd things a sign-up does.
type oddOpts struct {
	maxLen        int  // the password's maxlength, enforced by the server too
	alnumPattern  bool // pattern="[A-Za-z0-9]+" on the password, enforced too
	serverRules   bool // server-only: 8-12 characters, letters and digits only (said in a hint)
	emailTwice    bool // "confirm email"
	countryDOB    bool // a required country select and date of birth
	twoStep       bool // the address first, then the rest
	termsPage     bool // a terms page after the form
	code          bool // a code to confirm, not a link
	setPassword   bool // no password at sign-up: an emailed link sets it
	passwordless  bool // no password ever: sign in by emailed link
	refusePlus    bool // addresses with + are refused
	honeypot      bool // a field a person can't see, refused if filled (as BookStack's)
	registerTitle bool // the site's name has "Register" in it, so the sign-in page's title does too
	suggested     bool // the set-password page shows a suggested password in a text input (as WordPress's)
}

type oddUser struct {
	email, username, password string
	active                    bool
}

// oddApp signs up as opts says, emails its confirmation into box, and
// signs in with an address and password (or, passwordless, a link).
func oddApp(t *testing.T, box *imapmemserver.User, o oddOpts) (*httptest.Server, func() []*oddUser) {
	t.Helper()
	var mu sync.Mutex
	users := map[string]*oddUser{}
	tokens := map[string]*oddUser{} // confirm, set-password, and sign-in links
	codes := map[string]*oddUser{}
	pending := map[string]map[string]string{} // two-step: session → step 1's values
	s := &sessions{ids: map[string]bool{}}
	var srv *httptest.Server
	title := "Odd shop"
	if o.registerTitle {
		title = "Register Lab"
	}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>"+title+"</title><style>.trap{position:absolute;width:1px;height:1px;overflow:hidden;margin:-1px}</style></head><body>"+body+"</body></html>")
	}
	mailTo := func(to, subject, body string) {
		msg := "From: Odd <no-reply@odd.example>\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: " + time.Now().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/html\r\n\r\n" + body + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
	}
	pwAttrs := ""
	if o.maxLen > 0 {
		pwAttrs += fmt.Sprintf(` maxlength="%d"`, o.maxLen)
	}
	if o.alnumPattern {
		pwAttrs += ` pattern="[A-Za-z0-9]+"` //nolint:gosec // an HTML attribute, not a credential
	}
	pwHint := ""
	if o.serverRules {
		pwHint = `<small>8-12 characters, letters and numbers only.</small>` //nolint:gosec // a hint, not a credential
	}
	pwFields := `<label>Password <input name="password" type="password"` + pwAttrs + ` required></label>` + pwHint +
		`<label>Repeat password <input name="password2" type="password"` + pwAttrs + ` required></label>`
	if o.setPassword || o.passwordless {
		pwFields = ""
	}
	extra := ""
	if o.emailTwice {
		extra += `<label>Confirm email <input name="email2" type="email" required></label>`
	}
	if o.countryDOB {
		extra += `<label>Country <select name="country" required><option value="">Choose…</option><option value="nz">New Zealand</option><option value="us">United States</option></select></label>` +
			`<label>Date of birth <input name="dob" type="date" required></label>`
	}
	terms := `<label><input type="checkbox" name="terms" required> I accept the terms</label>`
	if o.termsPage {
		terms = ""
	}
	trap := ""
	if o.honeypot {
		trap = `<div class="trap" aria-hidden="true"><label>Username <input name="nickname"></label></div>`
	}
	full := trap + `<label>Username <input name="username" required></label>` + pwFields + extra + terms
	var form string
	if o.twoStep {
		form = `<h1>Create an account</h1><form method="post" action="/signup/1"><label>Email <input name="email" type="email" required></label><button>Continue</button></form>`
	} else {
		form = `<h1>Create an account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email" required></label>` + full + `<button>Create account</button></form>`
	}
	if o.passwordless {
		form = `<h1>Create an account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email" required></label>` + terms + `<button>Sign up</button></form>`
	}
	errorsOf := func(r *http.Request, email string) string {
		f := r.PostForm
		if o.refusePlus && strings.Contains(email, "+") {
			return "That email address is not valid."
		}
		if f.Get("nickname") != "" {
			return "Something went wrong."
		}
		if !o.setPassword && !o.passwordless {
			pw := f.Get("password")
			if pw == "" || pw != f.Get("password2") {
				return "The passwords must match."
			}
			if o.maxLen > 0 && len(pw) > o.maxLen {
				return fmt.Sprintf("Password must be at most %d characters.", o.maxLen)
			}
			if (o.alnumPattern || o.serverRules) && !regexp.MustCompile(`^[A-Za-z0-9]+$`).MatchString(pw) {
				return "Password may only contain letters and numbers."
			}
			if o.serverRules && (len(pw) < 8 || len(pw) > 12) {
				return "Password must be between 8 and 12 characters."
			}
		}
		if o.emailTwice && f.Get("email2") != email {
			return "The email addresses must match."
		}
		if o.countryDOB && (f.Get("country") == "" || f.Get("dob") == "") {
			return "Choose a country and give your date of birth."
		}
		if !o.termsPage && f.Get("terms") == "" {
			return "Accept the terms to continue."
		}
		return ""
	}
	created := func(w http.ResponseWriter, u *oddUser) {
		mu.Lock()
		users[u.email] = u
		tok := sessionID()
		tokens[tok] = u
		code := fmt.Sprintf("%06d", len(users)*137911%1000000)
		codes[code] = u
		mu.Unlock()
		switch {
		case o.code:
			mailTo(u.email, "Your confirmation code", "<p>Your confirmation code is <b>"+code+"</b>.</p>")
			page(w, `<h1>Enter the code we emailed you</h1><form method="post" action="/confirm-code"><input name="code" autocomplete="one-time-code"><button>Confirm</button></form>`)
		case o.setPassword:
			mailTo(u.email, "Set your password", `<p>To set your password, visit: <a href="`+srv.URL+`/set-password?t=`+tok+`">`+srv.URL+`/set-password?t=`+tok+`</a></p>`)
			page(w, "<p>Registration complete. Please check your email.</p>")
		case o.passwordless:
			mailTo(u.email, "Welcome", `<p><a href="`+srv.URL+`/magic?t=`+tok+`">Confirm and sign in</a></p>`)
			page(w, "<p>Check your inbox for a link.</p>")
		default:
			mailTo(u.email, "Confirm your account", `<p><a href="`+srv.URL+`/confirm?t=`+tok+`">Confirm your email</a></p>`)
			page(w, "<p>Thanks! Check your email to confirm your account.</p>")
		}
	}
	finish := func(w http.ResponseWriter, r *http.Request, email string) {
		if e := errorsOf(r, email); e != "" {
			page(w, `<p class="error">`+e+`</p>`+form)
			return
		}
		u := &oddUser{email: email, username: r.PostForm.Get("username"), password: r.PostForm.Get("password")}
		if o.termsPage {
			pre := sessionID()
			mu.Lock()
			pending[pre] = map[string]string{"email": u.email, "username": u.username, "password": u.password}
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: pre, Path: "/"}) //nolint:gosec // a test app
			page(w, `<h1>One more thing</h1><form method="post" action="/terms"><p>Please read our terms of service.</p><label><input type="checkbox" name="agree" required> I agree</label><button>Continue</button></form>`)
			return
		}
		created(w, u)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/signup">Sign up</a> <a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) { page(w, form) })
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		finish(w, r, r.PostForm.Get("email"))
	})
	mux.HandleFunc("POST /signup/1", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		email := r.PostForm.Get("email")
		if o.refusePlus && strings.Contains(email, "+") {
			page(w, `<p class="error">That email address is not valid.</p>`+form)
			return
		}
		pre := sessionID()
		mu.Lock()
		pending[pre] = map[string]string{"email": email}
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "step", Value: pre, Path: "/"}) //nolint:gosec // a test app
		page(w, `<h1>Almost there</h1><form method="post" action="/signup/2">`+full+`<button>Create account</button></form>`)
	})
	mux.HandleFunc("POST /signup/2", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		c, err := r.Cookie("step")
		mu.Lock()
		var email string
		if err == nil && pending[c.Value] != nil {
			email = pending[c.Value]["email"]
		}
		mu.Unlock()
		if email == "" {
			page(w, form)
			return
		}
		if e := errorsOf(r, email); e != "" {
			page(w, `<h1>Almost there</h1><p class="error">`+e+`</p><form method="post" action="/signup/2">`+full+`<button>Create account</button></form>`)
			return
		}
		finish(w, r, email)
	})
	mux.HandleFunc("POST /terms", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		c, err := r.Cookie("pre")
		mu.Lock()
		var p map[string]string
		if err == nil {
			p = pending[c.Value]
		}
		mu.Unlock()
		if p == nil || r.PostForm.Get("agree") == "" {
			page(w, "<p>Accept the terms.</p>")
			return
		}
		created(w, &oddUser{email: p["email"], username: p["username"], password: p["password"]})
	})
	mux.HandleFunc("POST /confirm-code", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := codes[r.FormValue("code")]
		if u != nil {
			u.active = true
		}
		mu.Unlock()
		if u == nil {
			page(w, `<p>Wrong code.</p><form method="post" action="/confirm-code"><input name="code" autocomplete="one-time-code"><button>Confirm</button></form>`)
			return
		}
		page(w, `<p>Confirmed. <a href="/login">Sign in</a></p>`)
	})
	mux.HandleFunc("GET /confirm", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := tokens[r.URL.Query().Get("t")]
		if u != nil {
			u.active = true
		}
		mu.Unlock()
		page(w, `<p>Confirmed. <a href="/login">Sign in</a></p>`)
	})
	mux.HandleFunc("GET /set-password", func(w http.ResponseWriter, r *http.Request) {
		if o.suggested {
			page(w, `<h1>Set your password</h1><form method="post" action="/set-password?t=`+r.URL.Query().Get("t")+
				`"><label>New password <input name="pass1" type="text" autocomplete="new-password" value="&amp;sugg3sted"></label><input type="hidden" name="p2" id="p2"><input type="submit" value="Save Password"></form>`+
				`<script>document.forms[0].addEventListener('submit', () => { document.getElementById('p2').value = document.forms[0].pass1.value; });</script>`)
			return
		}
		page(w, `<h1>Set your password</h1><form method="post" action="/set-password?t=`+r.URL.Query().Get("t")+
			`"><label>New password <input name="p1" type="password"></label><label>Again <input name="p2" type="password"></label><button>Save password</button></form>`)
	})
	mux.HandleFunc("POST /set-password", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		u := tokens[r.URL.Query().Get("t")]
		p1 := r.PostForm.Get("p1")
		if o.suggested {
			p1 = r.PostForm.Get("pass1")
		}
		ok := u != nil && p1 != "" && p1 == r.PostForm.Get("p2")
		if ok {
			u.password, u.active = p1, true
		}
		mu.Unlock()
		if !ok {
			page(w, "<p>The passwords must match.</p>")
			return
		}
		page(w, `<p>Your password is set. <a href="/login">Sign in</a></p>`)
	})
	signIn := func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
	mux.HandleFunc("GET /magic", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := tokens[r.URL.Query().Get("t")]
		delete(tokens, r.URL.Query().Get("t"))
		if u != nil {
			u.active = true
		}
		mu.Unlock()
		if u == nil {
			page(w, "<p>That link has expired.</p>")
			return
		}
		signIn(w, r)
	})
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="login" placeholder="Email or username"><input name="password" type="password"><button>Sign in</button></form>`
	if o.passwordless {
		loginForm = `<h1>Sign in</h1><form method="post" action="/login"><label>Email <input name="login" type="email"></label><button>Email me a sign-in link</button></form>`
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := users[r.FormValue("login")]
		if u == nil {
			for _, x := range users {
				if x.username == r.FormValue("login") && x.username != "" {
					u = x
				}
			}
		}
		mu.Unlock()
		if o.passwordless {
			if u != nil {
				tok := sessionID()
				mu.Lock()
				tokens[tok] = u
				mu.Unlock()
				mailTo(u.email, "Sign in", `<p><a href="`+srv.URL+`/magic?t=`+tok+`">Sign in</a></p>`)
			}
			page(w, "<p>Check your inbox.</p>")
			return
		}
		if u == nil || !u.active || u.password != r.FormValue("password") {
			page(w, "<p>Wrong details.</p>"+loginForm)
			return
		}
		signIn(w, r)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil || !s.valid(c.Value) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, "<h1>Your account</h1><p>Welcome back.</p>")
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []*oddUser {
		mu.Lock()
		defer mu.Unlock()
		var out []*oddUser
		for _, u := range users {
			out = append(out, u)
		}
		return out
	}
}

func oddRegister(t *testing.T, o oddOpts) (*authcfg.Config, *finding.Report, []*oddUser) {
	t.Helper()
	box, port := mailLab(t)
	srv, users := oddApp(t, box, o)
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
		recon.Root{}, auth.Login{})
	return accounts, rep, users()
}

// Sign-ups that do odd things: each makes an account that signs in.
func TestRegisterOdd(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name string
		o    oddOpts
		kind string
	}{
		{"maxlength and an alphanumeric pattern", oddOpts{maxLen: 12, alnumPattern: true}, authcfg.KindForm},
		{"rules only the server enforces", oddOpts{serverRules: true}, authcfg.KindForm},
		{"email twice, a country, a birth date", oddOpts{emailTwice: true, countryDOB: true}, authcfg.KindForm},
		{"two steps", oddOpts{twoStep: true}, authcfg.KindForm},
		{"a terms page after the form", oddOpts{termsPage: true}, authcfg.KindForm},
		{"a code to confirm", oddOpts{code: true}, authcfg.KindForm},
		{"an emailed link sets the password", oddOpts{setPassword: true}, authcfg.KindForm},
		{"passwordless", oddOpts{passwordless: true}, authcfg.KindMagic},
		{"a honeypot, and a site named Register", oddOpts{honeypot: true, registerTitle: true}, authcfg.KindForm},
		{"a suggested password to replace", oddOpts{setPassword: true, suggested: true, registerTitle: true}, authcfg.KindForm},
		{"everything at once", oddOpts{twoStep: true, serverRules: true, emailTwice: true, countryDOB: true, termsPage: true, code: true, honeypot: true}, authcfg.KindForm},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			accounts, rep, users := oddRegister(t, tt.o)
			if len(accounts.Accounts) != 1 || len(enginetest.Observations(rep, "auth.session")) != 1 {
				t.Fatalf("accounts %d, users %d\nnotes: %s", len(accounts.Accounts), len(users), notes(rep))
			}
			if k := accounts.Primary().Kind(); k != tt.kind {
				t.Errorf("kind %s, want %s", k, tt.kind)
			}
			if len(users) != 1 || !users[0].active {
				t.Errorf("users: %d, active %v", len(users), len(users) == 1 && users[0].active)
			}
		})
	}
}

// A site that refuses plus-addresses: the scan says so, and what to do.
func TestRegisterRefusesPlus(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	accounts, rep, _ := oddRegister(t, oddOpts{refusePlus: true})
	if len(accounts.Accounts) != 0 || !strings.Contains(notes(rep), "refused the address") || !strings.Contains(notes(rep), "catch-all") {
		t.Fatalf("notes: %s", notes(rep))
	}
}
