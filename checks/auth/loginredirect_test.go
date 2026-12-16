package auth_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// redirectApp signs alice in, then goes where next says, by mode: "any"
// (anywhere), "slash" (anything starting with "/", so //host too), "path"
// (a path on the site only), or "ignore" (always /account). /account sends
// a visitor to /login?next=/account.
func redirectApp(t *testing.T, mode string) *httptest.Server {
	form := func(next string) string {
		return `<form method="post" action="/login"><input type="hidden" name="next" value="` + html.EscapeString(next) + `">` +
			`<input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>"+form(r.URL.Query().Get("next"))+"</body></html>")
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("email") != "alice@example.com" || r.FormValue("password") != "correct horse" {
			fmt.Fprint(w, "<html><body><p>Wrong email or password.</p>"+form(r.FormValue("next"))+"</body></html>")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s3ss10n-alice", Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		next := r.FormValue("next")
		switch {
		case next == "" || mode == "ignore":
			next = "/account"
		case mode == "slash" && !strings.HasPrefix(next, "/"):
			next = "/account"
		case mode == "path" && (!strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`)):
			next = "/account"
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("sid"); err != nil {
			http.Redirect(w, r, "/login?next=/account", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Account</h1><a href="/logout">Sign out</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLoginRedirect(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	for _, c := range []struct {
		mode, value, note string // value: the form that went off the site; "" for none
	}{
		{"any", "https://", ""},
		{"slash", "//", ""},
		{"path", "", "honors next= for pages on the site, and refused it for other hosts"},
		{"ignore", "", ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Parallel()
			srv := redirectApp(t, c.mode)
			acct := authcfg.FormLogin("alice@example.com", "correct horse", srv.URL+"/login")
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)},
				recon.Root{}, auth.Login{}, auth.LoginRedirect{})
			fs := enginetest.Find(rep, "auth.login.open-redirect")
			switch {
			case c.value == "" && len(fs) != 0:
				t.Fatalf("%+v", fs)
			case c.value != "" && (len(fs) != 1 || fs[0].Evidence.Data["parameter"] != "next" ||
				!strings.HasPrefix(fs[0].Evidence.Data["value"], c.value) || !strings.HasSuffix(fs[0].Evidence.Data["value"], ".invalid/")):
				t.Fatalf("%+v\nnotes: %s", fs, notes(rep))
			}
			if c.note != "" && !strings.Contains(notes(rep), c.note) {
				t.Errorf("notes: %s", notes(rep))
			}
		})
	}
}
