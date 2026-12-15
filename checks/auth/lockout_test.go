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

// lockoutApp signs alice in with "correct horse"; with locks, three wrong
// passwords in a row lock the account (the right one is refused too). The
// check enters four (SetLockoutAttempts), as it enters eleven against a
// lockout of ten.
func lockoutApp(t *testing.T, locks bool) (*httptest.Server, func() int) {
	var mu sync.Mutex
	failures, wrongTries := 0, 0
	form := `<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html><body>"+form+"</body></html>") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		right := r.FormValue("email") == "alice@example.com" && r.FormValue("password") == "correct horse"
		if locks && failures >= 3 {
			fmt.Fprint(w, "<html><body><p>Your account is locked. Try again in 30 minutes.</p>"+form+"</body></html>")
			return
		}
		if !right {
			failures++
			wrongTries++
			fmt.Fprint(w, "<html><body><p>Wrong email or password.</p>"+form+"</body></html>")
			return
		}
		failures = 0
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s3ss10n" + fmt.Sprint(wrongTries), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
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
	return srv, func() int { mu.Lock(); defer mu.Unlock(); return wrongTries }
}

func TestLockout(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	auth.SetLockoutAttempts(t, 4)
	for _, c := range []struct {
		name             string
		locks, registers bool
		want             int
		note             string
	}{
		{"no lockout", false, true, 1, ""},
		{"locks after 3", true, true, 0, "no longer signs in with its own"},
		{"given, not registered", false, false, 0, "needs an account the scan registered"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv, wrong := lockoutApp(t, c.locks)
			acct := authcfg.FormLogin("alice@example.com", "correct horse", srv.URL+"/login")
			acct.Registered = c.registers
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)},
				recon.Root{}, auth.Login{}, auth.Lockout{})
			fs := enginetest.Find(rep, "auth.lockout.missing")
			if len(fs) != c.want {
				t.Fatalf("findings %d, want %d\nnotes: %s", len(fs), c.want, notes(rep))
			}
			if c.want == 1 && fs[0].Evidence.Data["wrong_passwords"] != "4" {
				t.Errorf("%+v", fs[0].Evidence.Data)
			}
			if c.note != "" && !strings.Contains(notes(rep), c.note) {
				t.Errorf("notes: %s", notes(rep))
			}
			// Each wrong password is submitted once: no retries (signInOnce).
			if c.registers && !c.locks && wrong() != 4 {
				t.Errorf("%d wrong passwords submitted, want 4", wrong())
			}
			if !c.registers && wrong() != 0 {
				t.Errorf("%d wrong passwords tried on an account the scan was given", wrong())
			}
		})
	}
}
