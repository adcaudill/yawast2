package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// credApp is a site with a sign-in form whose token is bound to a cookie
// set with the page, which accepts the pairs in accept (or, with any, any
// pair), and whose dashboard shows a sign-out link to a signed-in visitor.
type credApp struct {
	title  string
	accept map[string]string
	any    bool
	// errorPage answers a failed sign-in with the form again (200), not a
	// redirect back to it.
	errorPage bool
	// postLogout signs out with a form of its token and a button
	// (BookStack's), the token required.
	postLogout bool

	mu        sync.Mutex
	attempts  map[string]int
	sessions  map[string]bool
	signedOut int
}

func (a *credApp) server(t *testing.T) *httptest.Server {
	t.Helper()
	a.attempts, a.sessions = map[string]int{}, map[string]bool{}
	mux := http.NewServeMux()
	form := func(w http.ResponseWriter, msg string) {
		tok := token()
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: tok, Path: "/"}) //nolint:gosec // a test site
		fmt.Fprintf(w, `<html><head><title>%s</title></head><body><p>%s</p><form method="post" action="/login">
<input type="hidden" name="csrf" value="%s"><input type="text" name="username"><input type="password" name="password">
<input type="submit" name="go" value="Sign in"></form></body></html>`, a.title, msg, tok)
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { form(w, "") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("pre")
		if err != nil || c.Value != r.PostFormValue("csrf") {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		user, pass := r.PostFormValue("username"), r.PostFormValue("password")
		a.mu.Lock()
		a.attempts[user]++
		want, known := a.accept[user]
		ok := a.any || (known && want == pass)
		sid := ""
		if ok {
			sid = token()
			a.sessions[sid] = true
		}
		a.mu.Unlock()
		if !ok {
			if a.errorPage {
				form(w, "Invalid username or password.")
				return
			}
			http.Redirect(w, r, "/login?error=1", http.StatusFound)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test site
		http.Redirect(w, r, "/dash", http.StatusFound)
	})
	signedIn := func(r *http.Request) (string, bool) {
		c, err := r.Cookie("sid")
		if err != nil {
			return "", false
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return c.Value, a.sessions[c.Value]
	}
	mux.HandleFunc("GET /dash", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := signedIn(r); !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if a.postLogout {
			fmt.Fprint(w, `<html><body><h1>Dashboard</h1><form action="http://`+r.Host+`/logout" method="post"> `+
				`<input type="hidden" name="_token" value="tok-1" autocomplete="off"> <button class="icon-item" data-shortcut="logout"> `+
				`<svg class="svg-icon" data-icon="logout" role="presentation" viewBox="0 0 24 24"><path d="M0 0h24v24H0z"/></svg> `+
				`<div>Logout</div> </button> </form></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Dashboard</h1><a href="/logout">Sign out</a></body></html>`)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("_token") != "tok-1" {
			http.Error(w, "Page Expired", 419) // Laravel's: a token missing or wrong
			return
		}
		if sid, ok := signedIn(r); ok {
			a.mu.Lock()
			delete(a.sessions, sid)
			a.signedOut++
			a.mu.Unlock()
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		if sid, ok := signedIn(r); ok {
			a.mu.Lock()
			delete(a.sessions, sid)
			a.signedOut++
			a.mu.Unlock()
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// credForm is the sign-in form as the crawler found it: its token is long
// stale.
func credForm(base string) facts.Form {
	return form(base, "/login", "/login", []htmlx.Field{{Name: "csrf", Type: "hidden", Value: "stale"},
		{Name: "username", Type: "text"}, {Name: "password", Type: "password"}, {Name: "go", Type: "submit", Value: "Sign in"}})
}

func TestDefaultCredentials(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		app      *credApp
		settings engine.Settings
		user     string // the account reported, or ""
		product  string
		noAdmin  bool // admin must not be tried
	}{
		{name: "admin/admin, failures redirect", app: &credApp{title: "Acme", accept: map[string]string{"admin": "admin", "alice": "s3cret!"}}, user: "admin"},
		{name: "root/root, failures re-render", app: &credApp{title: "Acme", accept: map[string]string{"root": "root"}, errorPage: true}, user: "root"},
		{name: "DVWA's admin/password", app: &credApp{title: "Damn Vulnerable Web Application", accept: map[string]string{"admin": "password"}},
			user: "admin", product: "DVWA"},
		{name: "a second password for one account isn't guessed", app: &credApp{title: "Acme", accept: map[string]string{"admin": "password"}}},
		{name: "guest/guest", app: &credApp{title: "Acme", accept: map[string]string{"guest": "guest"}}, user: "guest"},
		{name: "a product's default", app: &credApp{title: "Grafana", accept: map[string]string{"admin": "admin"}}, user: "admin", product: "Grafana"},
		{name: "BookStack's, an address", app: &credApp{title: "Log In | BookStack", accept: map[string]string{"admin@admin.com": "password"}},
			user: "admin@admin.com", product: "BookStack"},
		{name: "no defaults", app: &credApp{title: "Acme", accept: map[string]string{"admin": "Tr0ub4dor&3"}}},
		{name: "everything signs in", app: &credApp{title: "Acme", any: true}},
		{name: "the scan's own account", app: &credApp{title: "Acme", accept: map[string]string{"admin": "admin"}},
			settings: engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("admin", "admin", ""))}, noAdmin: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := c.app.server(t)
			seed := enginetest.Seed{Forms: []facts.Form{credForm(srv.URL)}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, c.settings, seed, auth.DefaultCredentials{})
			fs := enginetest.Find(rep, "auth.default-credentials")
			switch {
			case c.user == "" && len(fs) != 0:
				t.Fatalf("unexpected: %+v", fs)
			case c.user != "" && (len(fs) != 1 || fs[0].Evidence.Data["username"] != c.user ||
				fs[0].Evidence.Data["product"] != c.product || fs[0].Evidence.Data["signed_out"] != "yes"):
				t.Fatalf("got %+v", fs)
			}
			c.app.mu.Lock()
			defer c.app.mu.Unlock()
			if c.user != "" && c.app.signedOut != 1 {
				t.Errorf("signed out %d times", c.app.signedOut)
			}
			if c.noAdmin && c.app.attempts["admin"] != 0 {
				t.Errorf("the scan's own account was tried %d times", c.app.attempts["admin"])
			}
			for u, n := range c.app.attempts {
				if n > 1 { // one guess per account; random controls are used once
					t.Errorf("%s tried %d times", u, n)
				}
			}
		})
	}
}

// TestDefaultCredentialsBudget: with user enumeration on the same form, no
// real username is tried more than four times in the scan.
func TestDefaultCredentialsBudget(t *testing.T) {
	t.Parallel()
	app := &credApp{title: "Acme", accept: map[string]string{"alice": "s3cret!"}}
	srv := app.server(t)
	seed := enginetest.Seed{Forms: []facts.Form{credForm(srv.URL)}}
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, seed, auth.DefaultCredentials{}, auth.UserEnum{})
	app.mu.Lock()
	defer app.mu.Unlock()
	for _, u := range []string{"admin", "root", "test", "guest"} {
		if n := app.attempts[u]; n > 4 {
			t.Errorf("%s tried %d times", u, n)
		}
	}
	if app.attempts["admin"] == 0 {
		t.Errorf("admin never tried: %v", app.attempts)
	}
}

// TestDefaultCredentialsSignInPage: the scan signed in, and its crawl never
// saw the sign-in form (the page sends a signed-in visitor on): the page
// it signed in on is read again, signed out.
func TestDefaultCredentialsSignInPage(t *testing.T) {
	t.Parallel()
	app := &credApp{title: "Log In | BookStack", accept: map[string]string{"admin@admin.com": "password"}, postLogout: true}
	srv := app.server(t)
	login, _ := url.Parse(srv.URL + "/login")
	seed := enginetest.Seed{Session: &facts.SessionInfo{LoginURL: login}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{}, seed, auth.DefaultCredentials{})
	if fs := enginetest.Find(rep, "auth.default-credentials"); len(fs) != 1 || fs[0].Evidence.Data["username"] != "admin@admin.com" ||
		fs[0].Evidence.Data["signed_out"] != "yes" {
		t.Errorf("got %+v", fs)
	}
}
