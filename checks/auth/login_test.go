package auth_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const sqlError = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"

func sessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sessions is a minimal session store.
type sessions struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (s *sessions) issue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := sessionID()
	s.ids[id] = true
	return id
}

func (s *sessions) valid(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[id]
}

// formApp signs in with an HTML form and a session cookie; the account
// area (only reachable signed in) has an injectable parameter.
func formApp(t *testing.T) *httptest.Server {
	s := &sessions{ids: map[string]bool{}}
	signedIn := func(r *http.Request) bool {
		c, err := r.Cookie("sid")
		return err == nil && s.valid(c.Value)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Shop</h1><a href="/login">Sign in</a> <a href="/account">My account</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><form method="post" action="/login"><input name="email" type="email">`+
			`<input name="password" type="password"><button>Sign in</button></form></body></html>`)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("email") != "alice@example.com" || r.FormValue("password") != "correct horse" {
			fmt.Fprint(w, `<html><body><p>Wrong email or password.</p><form method="post" action="/login"><input name="email" type="email">`+
				`<input name="password" type="password"><button>Sign in</button></form></body></html>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Account</h1><a href="/account/orders?id=7">Order 7</a> <a href="/logout">Sign out</a></body></html>`)
	})
	mux.HandleFunc("GET /account/orders", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		fmt.Fprint(w, "<p>Order details</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func scanSignedIn(t *testing.T, target string, login *authcfg.Account, checks ...engine.Check) *finding.Report {
	t.Helper()
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	all := append([]engine.Check{recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, discovery.Render{}}, checks...)
	return enginetest.RunWith(t, target, engine.Safe, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(login)}, all...)
}

func notes(rep *finding.Report) string {
	var out []string
	for _, c := range rep.Checks {
		out = append(out, c.Notes...)
	}
	return strings.Join(out, "\n")
}

func TestLoginForm(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := formApp(t)
	rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("alice@example.com", "correct horse", ""), sqli.Check{})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["cookies"] != "sid" || !strings.HasSuffix(s[0].Subject, "/login") {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	// The account area, reachable only signed in, was crawled and tested.
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 || !strings.Contains(f[0].Location.URL, "/account/orders") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	// The session cookie is redacted from the evidence.
	if c := strings.Join(f[0].Evidence.Request.Headers["Cookie"], ""); c != "sid=[redacted]" {
		t.Errorf("Cookie in evidence: %q", c)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := formApp(t)
	rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("alice@example.com", "wrong", ""), sqli.Check{})
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "did not succeed") {
		t.Errorf("notes: %s", notes(rep))
	}
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 0 {
		t.Error("the account area is unreachable without the session")
	}
}

// tokenApp is a single-page app: its script signs in with fetch, keeps the
// bearer token in localStorage, and calls an API that requires it.
func tokenApp(t *testing.T) *httptest.Server {
	s := &sessions{ids: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, `(function () {
  var root = document.getElementById("root"), tok = localStorage.getItem("token");
  if (!tok) {
    root.innerHTML = '<div><input id="u" placeholder="Username"><input id="p" type="password"><button id="go">Sign in</button></div>';
    document.getElementById("go").onclick = function () {
      fetch("/api/session", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({username: document.getElementById("u").value, password: document.getElementById("p").value})})
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) { if (j) { localStorage.setItem("token", j.token); location.reload(); } });
    };
    return;
  }
  root.textContent = "Welcome back";
  fetch("/api/orders?status=open", {headers: {"Authorization": "Bearer " + tok}});
})();`)
	})
	mux.HandleFunc("POST /api/session", func(w http.ResponseWriter, r *http.Request) {
		var c struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&c)
		if c.Username != "bob" || c.Password != "hunter22" {
			http.Error(w, `{"error":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"token":%q}`, s.issue())
	})
	mux.HandleFunc("GET /api/orders", func(w http.ResponseWriter, r *http.Request) {
		if !s.valid(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if strings.Count(r.URL.Query().Get("status"), "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":%q}`, sqlError)
			return
		}
		fmt.Fprint(w, `[]`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<!doctype html><html><body><noscript>Enable JavaScript.</noscript><div id="root"></div><script src="/static/app.js"></script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLoginToken(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := tokenApp(t)
	rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("bob", "hunter22", ""), sqli.Check{})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["authorization"] != "Bearer" || s[0].Data["scripted"] != "true" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	// The API the signed-in app calls, which needs the token, was tested.
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 || !strings.Contains(f[0].Location.URL, "/api/orders") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if a := strings.Join(f[0].Evidence.Request.Headers["Authorization"], ""); a != "[redacted]" {
		t.Errorf("Authorization in evidence: %q", a)
	}
}

// TestLoginFollowsSignInLink: a sign-in page at a path no list has is found
// through the target page's "Log in" link.
func TestLoginFollowsSignInLink(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/logout">Log out</a> <a href="/members/enter">Log in</a></body></html>`)
	})
	mux.HandleFunc("GET /members/enter", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><form method="post" action="/members/enter"><input name="user">`+
			`<input name="pass" type="password"><button>Go</button></form></body></html>`)
	})
	mux.HandleFunc("POST /members/enter", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("user") != "bob" || r.FormValue("pass") != "hunter22" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s1", Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		fmt.Fprint(w, `<html><body>Welcome, bob</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("bob", "hunter22", ""))
	if s := enginetest.Observations(rep, "auth.session"); len(s) != 1 || !strings.HasSuffix(s[0].Subject, "/members/enter") {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
}

// TestPasswordInURL signs in with a form submitted with GET, which puts
// the password in the URL: the form and the request signing in sent are
// one finding, which never shows the password.
func TestPasswordInURL(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("browser")
	}
	mux := http.NewServeMux()
	form := `<html><body><form action="/session"><input name="user"><input name="pass" type="password"><button>Sign in</button></form></body></html>`
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, form) })
	mux.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("user") != "alice" || r.URL.Query().Get("pass") != "s3cret-pass" {
			fmt.Fprint(w, form)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sessionID(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		fmt.Fprint(w, `<html><body><h1>Welcome</h1></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("alice", "s3cret-pass", srv.URL+"/login"), web.URLs{})
	var got []finding.Finding
	for _, f := range rep.Findings {
		if f.RuleID == "auth.password.in-url" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("got %d password findings, want 1: %v\n%s", len(got), enginetest.RuleIDs(rep), notes(rep))
	}
	f := got[0]
	if f.Location.URL != srv.URL+"/session" || f.Location.Parameter != "pass" || f.Confidence != finding.ConfidenceCertain {
		t.Errorf("location %+v, confidence %s", f.Location, f.Confidence)
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "s3cret-pass") {
		t.Errorf("the password is in the finding: %s", b)
	}
}

// twoStepApp asks for the username on one page and the password on the
// next (MantisBT's sign-in), or on the same page once a script shows the
// password input (identifier-first sign-ins); its home page has a
// newsletter box, which isn't a sign-in.
func twoStepApp(t *testing.T, samePage bool) *httptest.Server {
	s := &sessions{ids: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><title>News</title></head><body><form action="/subscribe"><input type="email" name="email" placeholder="Your email">`+
			`<button>Subscribe</button></form><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		if samePage {
			fmt.Fprint(w, `<html><head><title>Sign in</title></head><body><form method="post" action="/session">`+
				`<input name="username" autocomplete="username"><div id="pw" style="display:none"><input type="password" name="password"></div>`+
				`<button type="button" id="next" onclick="if (document.querySelector('[name=username]').value === 'alice') `+
				`{ document.getElementById('pw').style.display = 'block'; this.style.display = 'none'; document.getElementById('go').style.display = 'inline'; }">Next</button>`+
				`<button id="go" style="display:none">Sign in</button></form></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><head><title>Login</title></head><body><form method="post" action="/login_password_page">`+
			`<label for="u">Username</label><input id="u" name="username"><input type="submit" value="Login"></form></body></html>`)
	})
	mux.HandleFunc("POST /login_password_page", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "alice" {
			fmt.Fprint(w, `<html><body><p>Unknown user.</p><a href="/login">Try again</a></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><head><title>Login</title></head><body><p>alice</p><form method="post" action="/session">`+
			`<input type="hidden" name="username" value="alice"><input type="password" name="password"><input type="submit" value="Login"></form></body></html>`)
	})
	mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "alice" || r.FormValue("password") != "correct horse" {
			// Back to the username step, as MantisBT does: no password
			// input left on the page, and still not signed in.
			http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || !s.valid(c.Value) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Account</h1></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLoginTwoSteps(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name     string
		samePage bool
		loginURL string
		user     string
		ok       bool
	}{
		{"wrong password, back to the username step", false, "/login", "alice:wrong", false},
		{"two pages", false, "", "alice", true},
		{"two pages, --login-url", false, "/login", "alice", true},
		{"password shown on the same page", true, "", "alice", true},
		{"unknown user", false, "/login", "mallory", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := twoStepApp(t, tt.samePage)
			user, pass, wrong := strings.Cut(tt.user, ":")
			if !wrong {
				pass = "correct horse"
			}
			login := authcfg.FormLogin(user, pass, "")
			if tt.loginURL != "" {
				login.Form.URL = srv.URL + tt.loginURL
			}
			rep := scanSignedIn(t, srv.URL+"/", login)
			s := enginetest.Observations(rep, "auth.session")
			if tt.ok && (len(s) != 1 || s[0].Data["cookies"] != "sid" || !strings.HasSuffix(s[0].Subject, "/login")) {
				t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
			}
			if !tt.ok && (len(s) != 0 || !strings.Contains(notes(rep), "did not succeed")) {
				t.Fatalf("signed in as an unknown user: %+v\nnotes: %s", s, notes(rep))
			}
		})
	}
}

// TestLoginRefusedElsewhere: a wrong password answered with the sign-in
// form at another URL (POST /session renders it) isn't a sign-in, though
// the browser left the page it filled in; a page asking for a new
// password (two inputs) after signing in is.
func TestLoginRefusedElsewhere(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		password string
		ok       bool
	}{{"wrong", false}, {"correct horse", true}} {
		s := &sessions{ids: map[string]bool{}}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `<html><body><form method="post" action="/session"><input name="user"><input type="password" name="pass"><button>Sign in</button></form></body></html>`)
		})
		mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("pass") != "correct horse" {
				fmt.Fprint(w, `<html><body><p>Wrong password.</p><form method="post" action="/session"><input name="user"><input type="password" name="pass"><button>Sign in</button></form></body></html>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		})
		mux.HandleFunc("GET /account/password", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `<html><body><p>Choose a new password.</p><form method="post"><input type="password" name="new"><input type="password" name="confirm"><button>Save</button></form></body></html>`)
		})
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<html><body>Home</body></html>`) })
		srv := httptest.NewServer(mux)
		rep := scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("alice", tt.password, srv.URL+"/login"))
		srv.Close()
		if got := len(enginetest.Observations(rep, "auth.session")) == 1; got != tt.ok {
			t.Errorf("password %q: signed in %v, want %v\nnotes: %s", tt.password, got, tt.ok, notes(rep))
		}
	}
}

// TestCheckURLFromLanding: signing in lands on a page anyone may see (a
// store's home); the account page it links to is found to confirm a lost
// session (asked without the session, it sends the browser to sign in),
// and the Sign out link isn't tried.
func TestCheckURLFromLanding(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	s := &sessions{ids: map[string]bool{}}
	var mu sync.Mutex
	anonAccount, logouts := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Shop</h1><a href="/login">Log in</a> <a href="/customer/info">My account</a> <a href="/logout">Log out</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><form method="post" action="/login"><input name="email" type="email">`+
			`<input name="password" type="password"><button>Log in</button></form></body></html>`)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("password") != "correct horse" {
			fmt.Fprint(w, `<p>Wrong.</p>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /customer/info", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || !s.valid(c.Value) {
			mu.Lock()
			anonAccount++
			mu.Unlock()
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<h1>Customer info</h1>`)
	})
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		logouts++
		mu.Unlock()
		fmt.Fprint(w, `bye`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	scanSignedIn(t, srv.URL+"/", authcfg.FormLogin("alice@example.com", "correct horse", ""))
	mu.Lock()
	defer mu.Unlock()
	if anonAccount == 0 || logouts != 0 {
		t.Errorf("account page asked without the session %d times, sign-outs %d", anonAccount, logouts)
	}
}

// TestLoginAdminURL: the administration has its own sign-in and cookie
// (Joomla's /administrator/); with admin_url, the scan signs in there too
// and crawls it.
func TestLoginAdminURL(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	site, admin := &sessions{ids: map[string]bool{}}, &sessions{ids: map[string]bool{}}
	in := func(s *sessions, name string, r *http.Request) bool {
		c, err := r.Cookie(name)
		return err == nil && s.valid(c.Value)
	}
	form := func(action string) string {
		return `<html><body><form method="post" action="` + action + `"><input name="username"><input name="passwd" type="password"><button>Log in</button></form></body></html>`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !in(site, "site", r) {
			fmt.Fprint(w, form("/"))
			return
		}
		fmt.Fprint(w, `<html><body><h1>Welcome, alice</h1><a href="/logout">Log out</a></body></html>`)
	})
	mux.HandleFunc("POST /{$}", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "alice" || r.FormValue("passwd") != "correct horse" {
			fmt.Fprint(w, form("/"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "site", Value: site.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /administrator/{$}", func(w http.ResponseWriter, r *http.Request) {
		if !in(admin, "admin", r) {
			fmt.Fprint(w, form("/administrator/"))
			return
		}
		fmt.Fprint(w, `<html><body><h1>Control panel</h1><a href="/administrator/reports?id=1">Reports</a></body></html>`)
	})
	mux.HandleFunc("POST /administrator/{$}", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "alice" || r.FormValue("passwd") != "correct horse" {
			fmt.Fprint(w, form("/administrator/"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "admin", Value: admin.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/administrator/", http.StatusSeeOther)
	})
	var reached atomic.Bool
	mux.HandleFunc("GET /administrator/reports", func(w http.ResponseWriter, r *http.Request) {
		if in(admin, "admin", r) {
			reached.Store(true)
		}
		fmt.Fprint(w, `<html><body><h1>Reports</h1></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	acct := authcfg.FormLogin("alice", "correct horse", "")
	acct.Form.AdminURL = "/administrator/"
	rep := scanSignedIn(t, srv.URL+"/", acct)
	if len(enginetest.Observations(rep, "auth.session")) != 1 || !reached.Load() {
		t.Errorf("the administration wasn't reached signed in; notes: %s", notes(rep))
	}
}
