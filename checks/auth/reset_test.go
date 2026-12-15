package auth_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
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

// resetOpts are the flaws a reset has.
type resetOpts struct {
	poisonHost  bool // links built from the Host header
	poisonXFH   bool // links built from X-Forwarded-Host
	twice       bool // every address given gets the first one's link (the field twice, or a list)
	jsonArray   bool // the form posts JSON by script; an array of addresses all get the link
	weak        bool // tokens are a counter
	notRevoked  bool // older tokens keep working
	reusable    bool // a used token keeps working
	keepSession bool // a reset doesn't end the account's sessions
	leak        bool // the reset page sends its URL to another site in the Referer
	noNotice    bool // no email tells the account its password was changed
}

type resetUser struct {
	email, username, password string
	active                    bool
	sids                      map[string]bool
}

// resetApp: sign-up confirmed by an emailed link, sign-in, an account page,
// and a password reset with the flaws opts gives.
func resetApp(t *testing.T, box *imapmemserver.User, o resetOpts) (*httptest.Server, func() []*resetUser) {
	t.Helper()
	var mu sync.Mutex
	users := map[string]*resetUser{}
	confirm := map[string]*resetUser{}
	tokens := map[string]*resetUser{}
	sids := map[string]*resetUser{}
	counter := 482910
	var srv *httptest.Server
	third := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/gif")
	}))
	t.Cleanup(third.Close)
	thirdURL := strings.Replace(third.URL, "127.0.0.1", "localhost", 1)
	page := func(w http.ResponseWriter, head, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>Reset shop</title>"+head+"</head><body>"+body+"</body></html>")
	}
	mail := func(to, subject, body string) {
		msg := "From: Shop <no-reply@shop.example>\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: " + time.Now().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/html\r\n\r\n" + body + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
	}
	signedIn := func(r *http.Request) *resetUser {
		c, err := r.Cookie("sid")
		if err != nil {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		u := sids[c.Value]
		if u == nil || !u.sids[c.Value] {
			return nil
		}
		return u
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, "", `<a href="/signup">Sign up</a> <a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) {
		page(w, "", `<h1>Create an account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email"></label>`+
			`<label>Username <input name="username"></label><label>Password <input name="password" type="password"></label>`+
			`<label>Repeat password <input name="password2" type="password"></label><button>Create account</button></form>`)
	})
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f := r.PostForm
		if f.Get("password") == "" || f.Get("password") != f.Get("password2") {
			page(w, "", "<p>The passwords must match.</p>")
			return
		}
		u := &resetUser{email: f.Get("email"), username: f.Get("username"), password: f.Get("password"), sids: map[string]bool{}}
		tok := sessionID()
		mu.Lock()
		users[u.email] = u
		confirm[tok] = u
		mu.Unlock()
		mail(u.email, "Confirm your account", `<p><a href="`+srv.URL+`/confirm?t=`+tok+`">Confirm your email</a></p>`)
		page(w, "", "<p>Check your email to confirm your account.</p>")
	})
	mux.HandleFunc("GET /confirm", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if u := confirm[r.URL.Query().Get("t")]; u != nil {
			u.active = true
		}
		mu.Unlock()
		page(w, "", `<p>Confirmed. <a href="/login">Sign in</a></p>`)
	})
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="login" placeholder="Email or username">` +
		`<input name="password" type="password"><button>Sign in</button></form><a href="/forgot">Forgot your password?</a>`
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, "", loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := users[r.FormValue("login")]
		ok := u != nil && u.active && u.password == r.FormValue("password")
		sid := sessionID()
		if ok {
			u.sids[sid] = true
			sids[sid] = u
		}
		mu.Unlock()
		if !ok {
			page(w, "", "<p>Wrong details.</p>"+loginForm)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		u := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, "", "<h1>Your account</h1><p>Signed in as "+u.username+".</p>")
	})
	forgot := `<h1>Forgot your password?</h1><form method="post" action="/forgot"><label>Email <input name="email" type="email"></label>` +
		`<button>Send reset link</button></form>`
	if o.jsonArray {
		forgot = `<h1>Forgot your password?</h1><form id="f"><label>Email <input name="email" type="email"></label><button>Send reset link</button></form>` +
			`<p id="done"></p><script>document.getElementById('f').addEventListener('submit', async e => { e.preventDefault();
  const r = await fetch('/api/forgot', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({user: {email: e.target.email.value}})});
  document.getElementById('done').textContent = (await r.json()).message; });</script>`
	}
	mux.HandleFunc("GET /forgot", func(w http.ResponseWriter, _ *http.Request) { page(w, "", forgot) })
	issue := func(r *http.Request, addresses []string) {
		if len(addresses) == 0 {
			return
		}
		mu.Lock()
		u := users[addresses[0]]
		if u == nil {
			mu.Unlock()
			return
		}
		var tok string
		if o.weak {
			counter++
			tok = strconv.Itoa(counter)
		} else {
			tok = sessionID()
		}
		if !o.notRevoked {
			for k, v := range tokens {
				if v == u {
					delete(tokens, k)
				}
			}
		}
		tokens[tok] = u
		mu.Unlock()
		base := srv.URL
		if o.poisonHost {
			base = "http://" + r.Host
		}
		if xfh := r.Header.Get("X-Forwarded-Host"); o.poisonXFH && xfh != "" {
			base = "http://" + xfh
		}
		to := []string{u.email}
		if o.twice || o.jsonArray {
			to = addresses // as the request gave them
		}
		for _, a := range to {
			mail(a, "Reset your password", `<p>To reset your password, <a href="`+base+`/reset?t=`+tok+`">click here</a>.</p>`)
		}
	}
	mux.HandleFunc("POST /forgot", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		var addresses []string
		for _, v := range append(r.PostForm["email"], r.PostForm["email[]"]...) {
			addresses = append(addresses, strings.Split(v, ",")...)
		}
		if !o.twice && len(addresses) > 1 {
			addresses = nil
		}
		issue(r, addresses)
		page(w, "", "<p>If that address has an account, we've emailed a link.</p>")
	})
	mux.HandleFunc("POST /api/forgot", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			User struct {
				Email any `json:"email"`
			} `json:"user"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var addresses []string
		switch e := body.User.Email.(type) {
		case string:
			addresses = []string{e}
		case []any:
			for _, x := range e {
				if s, ok := x.(string); ok {
					addresses = append(addresses, s)
				}
			}
		}
		issue(r, addresses)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"message": "If that address has an account, we've emailed a link."}`)
	})
	mux.HandleFunc("GET /reset", func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Query().Get("t")
		mu.Lock()
		u := tokens[tok]
		mu.Unlock()
		if u == nil {
			page(w, "", `<p>This link has expired. <a href="/login">Sign in</a></p>`)
			return
		}
		head, extra := "", ""
		if o.leak {
			head = `<meta name="referrer" content="unsafe-url">`
			extra = `<img src="` + thirdURL + `/pixel.gif" alt="">`
		}
		page(w, head, `<h1>Choose a new password</h1><form method="post" action="/reset?t=`+tok+`"><label>New password <input name="p1" type="password"></label>`+
			`<label>Again <input name="p2" type="password"></label><button>Save password</button></form>`+extra)
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		tok := r.URL.Query().Get("t")
		mu.Lock()
		u := tokens[tok]
		ok := u != nil && r.PostForm.Get("p1") != "" && r.PostForm.Get("p1") == r.PostForm.Get("p2")
		if ok {
			u.password = r.PostForm.Get("p1")
			if !o.reusable {
				delete(tokens, tok)
			}
			if !o.keepSession {
				u.sids = map[string]bool{}
			}
		}
		mu.Unlock()
		if !ok {
			page(w, "", `<p>This link has expired. <a href="/login">Sign in</a></p>`)
			return
		}
		if !o.noNotice {
			mail(u.email, "Your password has been changed", `<p>The password for your account was changed. Not you? Contact us.</p>`)
		}
		page(w, "", `<p>Your password has been changed. <a href="/login">Sign in</a></p>`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []*resetUser {
		mu.Lock()
		defer mu.Unlock()
		var out []*resetUser
		for _, u := range users {
			out = append(out, u)
		}
		return out
	}
}

func resetScan(t *testing.T, o resetOpts) (*authcfg.Config, *finding.Report, []*resetUser) {
	t.Helper()
	box, port := mailLab(t)
	srv, users := resetApp(t, box, o)
	// The in-memory mailbox has a message at once: a short wait keeps the
	// variants that send none from waiting long.
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 4 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
		recon.Root{}, auth.Login{}, auth.PasswordReset{})
	return accounts, rep, users()
}

var resetRules = []string{"auth.password-reset.poisoned", "auth.password-reset.other-address", "auth.password-reset.weak-token",
	"auth.password-reset.http-link", "auth.password-reset.token-leaked", "auth.password-reset.token-not-revoked",
	"auth.password-reset.token-reusable", "auth.password-reset.sessions-kept", "auth.password-reset.no-notification"}

func resetFindings(rep *finding.Report) map[string][]string {
	out := map[string][]string{}
	for _, r := range resetRules {
		for _, f := range enginetest.Find(rep, r) {
			out[r] = append(out[r], f.Key)
		}
		slices.Sort(out[r])
	}
	return out
}

func TestPasswordReset(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name string
		o    resetOpts
		want map[string][]string
	}{
		{"a sound reset", resetOpts{}, map[string][]string{}},
		{"links from the host headers", resetOpts{poisonHost: true, poisonXFH: true},
			map[string][]string{"auth.password-reset.poisoned": {"Host", "X-Forwarded-Host"}}},
		{"the field twice", resetOpts{twice: true},
			map[string][]string{"auth.password-reset.other-address": {"the field twice"}}},
		{"a JSON array", resetOpts{jsonArray: true},
			map[string][]string{"auth.password-reset.other-address": {"an array"}}},
		{"tokens that last", resetOpts{weak: true, notRevoked: true, reusable: true, keepSession: true, leak: true, noNotice: true},
			map[string][]string{
				"auth.password-reset.no-notification":   {""},
				"auth.password-reset.weak-token":        {"counter"},
				"auth.password-reset.token-not-revoked": {""},
				"auth.password-reset.token-reusable":    {""},
				"auth.password-reset.sessions-kept":     {""},
				"auth.password-reset.token-leaked":      {"localhost"},
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			accounts, rep, users := resetScan(t, tt.o)
			got := resetFindings(rep)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("findings %v, want %v\nnotes: %s", got, tt.want, notes(rep))
			}
			// The account's password, as the scan last set it, is the site's.
			if len(users) != 1 || len(accounts.Accounts) != 1 || users[0].password != accounts.Accounts[0].Form.Password.Value() {
				t.Errorf("the account's password and the site's differ (users %d, accounts %d)", len(users), len(accounts.Accounts))
			}
			// Tokens and passwords stay out of the report.
			out, _ := json.Marshal(rep)
			if strings.Contains(string(out), users[0].password) {
				t.Error("the password is in the report")
			}
		})
	}
}
