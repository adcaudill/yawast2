package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// lockoutApp signs alice in with "correct horse". Its lockout, by mode:
// "none"; "locks", three wrong passwords in a row lock the account (the
// right one is refused too), counted under a lock; "race", the same, but
// the count is checked, the password checked (slowly), and the count
// raised after, so attempts sent together all pass; "xff", the same as
// "locks", kept by the X-Forwarded-For address. The check enters four one
// at a time (SetLockoutAttempts), as it enters eleven against a lockout of
// ten.
func lockoutApp(t *testing.T, mode string) (*httptest.Server, func() int) {
	var mu sync.Mutex
	failures := map[string]int{}
	wrongTries := 0
	form := `<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/login">Sign in</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html><body>"+form+"</body></html>") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		key := ""
		if mode == "xff" {
			key = r.Header.Get("X-Forwarded-For")
		}
		right := r.FormValue("email") == "alice@example.com" && r.FormValue("password") == "correct horse"
		mu.Lock()
		locked := mode != "none" && failures[key] >= 3
		if mode == "race" {
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
		}
		defer mu.Unlock()
		if locked {
			fmt.Fprint(w, "<html><body><p>Your account is locked. Try again in 30 minutes.</p>"+form+"</body></html>")
			return
		}
		if !right {
			failures[key]++
			wrongTries++
			fmt.Fprint(w, "<html><body><p>Wrong email or password.</p>"+form+"</body></html>")
			return
		}
		failures[key] = 0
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
		name, mode string
		registers  bool
		want       []string // rules reported
		note       string
	}{
		{"no lockout", "none", true, []string{"auth.lockout.missing"}, ""},
		{"locks after 3", "locks", true, nil, "the lockout keeps up with attempts sent together"},
		{"race", "race", true, []string{"auth.lockout.race"}, ""},
		{"kept by X-Forwarded-For", "xff", true, []string{"auth.lockout.header-bypass"}, ""},
		{"given, not registered", "none", false, nil, "needs an account the scan registered"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv, wrong := lockoutApp(t, c.mode)
			acct := authcfg.FormLogin("alice@example.com", "correct horse", srv.URL+"/login")
			acct.Registered = c.registers
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)},
				recon.Root{}, auth.Login{}, auth.Lockout{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("findings %v, want %v\nnotes: %s", got, c.want, notes(rep))
			}
			if c.mode == "none" && c.registers {
				fs := enginetest.Find(rep, "auth.lockout.missing")
				if fs[0].Evidence.Data["wrong_passwords"] != "4" {
					t.Errorf("%+v", fs[0].Evidence.Data)
				}
			}
			if c.mode == "xff" {
				if h := enginetest.Find(rep, "auth.lockout.header-bypass")[0].Evidence.Data["headers"]; h != "X-Forwarded-For" {
					t.Errorf("headers %q", h)
				}
			}
			if c.note != "" && !strings.Contains(notes(rep), c.note) {
				t.Errorf("notes: %s", notes(rep))
			}
			// Each wrong password is submitted once (no retries: signInOnce):
			// one replayed alone, 20 at once, 4 replayed one at a time, 4
			// in the browser.
			if c.registers && c.mode == "none" && wrong() != 1+20+4+4 {
				t.Errorf("%d wrong passwords submitted, want 29", wrong())
			}
			if !c.registers && wrong() != 0 {
				t.Errorf("%d wrong passwords tried on an account the scan was given", wrong())
			}
		})
	}
}
