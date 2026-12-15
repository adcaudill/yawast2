package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// exactApp signs alice in with "Correct Horse 9", compared as mode says:
// "exact", "fold" (case-insensitively), or "prefix" (only as many
// characters as the password has: what's typed after them is ignored).
func exactApp(t *testing.T, mode string) (*httptest.Server, func() int) {
	t.Helper()
	const real = "Correct Horse 9"
	var mu sync.Mutex
	wrong := 0
	form := `<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html><body>"+form+"</body></html>") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		pw := r.FormValue("password")
		ok := pw == real
		switch mode {
		case "fold":
			ok = strings.EqualFold(pw, real)
		case "prefix":
			ok = strings.HasPrefix(pw, real)
		}
		if r.FormValue("email") != "alice@example.com" || !ok {
			mu.Lock()
			wrong++
			mu.Unlock()
			fmt.Fprint(w, "<html><body><p>Wrong email or password.</p>"+form+"</body></html>")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s3ss10n", Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("sid"); err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Account</h1><a href="/logout">Sign out</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() int { mu.Lock(); defer mu.Unlock(); return wrong }
}

func TestPasswordExact(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	for _, c := range []struct{ mode, want string }{
		{"exact", ""}, {"fold", "auth.password.case-insensitive"}, {"prefix", "auth.password.truncated"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Parallel()
			srv, wrong := exactApp(t, c.mode)
			acct := authcfg.FormLogin("alice@example.com", "Correct Horse 9", srv.URL+"/login")
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)},
				recon.Root{}, auth.Login{}, auth.PasswordExact{})
			got := ""
			for _, f := range rep.Findings {
				if strings.HasPrefix(f.RuleID, "auth.password.") {
					got += f.RuleID
				}
			}
			if got != c.want {
				t.Errorf("got %q, want %q\nnotes: %s", got, c.want, notes(rep))
			}
			if n := wrong(); n > 2 {
				t.Errorf("%d wrong passwords tried (two at most)", n)
			}
		})
	}
}
