package auth_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func token() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var loginFields = []htmlx.Field{{Name: "username", Type: "text"}, {Name: "password", Type: "password"}, {Name: "go", Type: "submit", Value: "Login"}}

// attempts counts the submissions of each username.
var attempts struct {
	mu sync.Mutex
	n  map[string]int
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	attempts.mu.Lock()
	attempts.n = map[string]int{}
	attempts.mu.Unlock()
	count := func(u string) {
		attempts.mu.Lock()
		attempts.n[u]++
		attempts.mu.Unlock()
	}
	page := func(w http.ResponseWriter, status int, msg string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "<html>\n<form><input name=csrf value=%s></form>\n<p>%s</p>\n</html>", token(), msg) //nolint:gosec,nolintlint // test fixture; gosec flags it only sometimes
	}
	// Different messages for known and unknown users.
	mux.HandleFunc("POST /login-msg", func(w http.ResponseWriter, r *http.Request) {
		count(r.PostFormValue("username"))
		if r.PostFormValue("username") == "admin" {
			page(w, 401, "Incorrect password.")
			return
		}
		page(w, 401, "No such account.")
	})
	// Same message; known users are slower.
	mux.HandleFunc("POST /login-timing", func(w http.ResponseWriter, r *http.Request) {
		count(r.PostFormValue("username"))
		if r.PostFormValue("username") == "admin" {
			time.Sleep(80 * time.Millisecond)
		}
		page(w, 401, "Invalid username or password.")
	})
	// Uniform: same message, same work for everyone.
	mux.HandleFunc("POST /login-safe", func(w http.ResponseWriter, r *http.Request) {
		count(r.PostFormValue("username"))
		time.Sleep(30 * time.Millisecond)
		page(w, 401, "Invalid username or password.")
	})
	// Only a configured account exists.
	mux.HandleFunc("POST /login-custom", func(w http.ResponseWriter, r *http.Request) {
		count(r.PostFormValue("username"))
		if r.PostFormValue("username") == "jsmith" {
			page(w, 401, "Incorrect password.")
			return
		}
		page(w, 401, "No such account.")
	})
	mux.HandleFunc("POST /forgot", func(w http.ResponseWriter, r *http.Request) {
		count(r.PostFormValue("email"))
		if r.PostFormValue("email") == "jsmith" {
			page(w, 200, "Reset link sent.")
			return
		}
		page(w, 200, "We could not find that account.")
	})
	// A contact form with a "name" field is not an authentication form.
	mux.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
		page(w, 200, "Thanks, "+r.PostFormValue("name"))
	})
	return httptest.NewServer(mux)
}

func form(base, page, action string, fields []htmlx.Field) facts.Form {
	pu, _ := url.Parse(base + page)
	au, _ := url.Parse(base + action)
	return facts.Form{Page: pu, Form: htmlx.Form{Method: "POST", Action: au, Fields: fields}}
}

func appForms(base string) []facts.Form {
	return []facts.Form{
		form(base, "/", "/login-msg", loginFields),
		form(base, "/", "/login-timing", loginFields),
		form(base, "/", "/login-safe", loginFields),
		form(base, "/", "/login-custom", loginFields),
		form(base, "/account/forgot-password", "/forgot", []htmlx.Field{{Name: "email", Type: "email"}}),
		form(base, "/contact", "/contact", []htmlx.Field{{Name: "name", Type: "text"}, {Name: "message", Type: "textarea"}}),
	}
}

func TestUserEnum(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	// Each form is its own application's (its own accounts), scanned alone.
	got := map[string]finding.Finding{}
	for _, f := range appForms(srv.URL) {
		seed := enginetest.Seed{Forms: []facts.Form{f}}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Usernames: []string{"jsmith"}}, seed, auth.UserEnum{})
		for _, f := range rep.Findings {
			u, _ := url.Parse(f.Location.URL)
			got[u.Path] = f
		}
	}
	want := map[string]struct{ rule, user string }{
		"/login-msg":    {"auth.user-enum.response", "admin"},
		"/login-timing": {"auth.user-enum.timing", "admin"},
		"/login-custom": {"auth.user-enum.response", "jsmith"},
		"/forgot":       {"auth.user-enum.response", "jsmith"},
	}
	for path, w := range want {
		f, ok := got[path]
		if !ok || f.RuleID != w.rule || f.Evidence.Data["username"] != w.user {
			t.Errorf("%s: got %s %v, want %s for %s", path, f.RuleID, f.Evidence.Data, w.rule, w.user)
		}
	}
	for path, f := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("false positive: %s %s %v", path, f.RuleID, f.Evidence.Data)
		}
	}
}

// TestUserEnumBudget: forms of one application share its accounts; no
// username is submitted more than four times in the scan, and reset forms
// are left alone without --username.
func TestUserEnumBudget(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	seed := enginetest.Seed{Forms: appForms(srv.URL)}
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, seed, auth.UserEnum{})
	attempts.mu.Lock()
	defer attempts.mu.Unlock()
	for _, u := range []string{"admin", "administrator", "root", "test", "user", "guest", "demo", "support", "info", "webmaster"} {
		if n := attempts.n[u]; n > 4 {
			t.Errorf("%s submitted %d times", u, n)
		}
	}
	if attempts.n["admin"] == 0 {
		t.Error("admin was never tried")
	}
	noted := false
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			noted = noted || strings.Contains(n, "password reset forms were not tested")
		}
	}
	if !noted {
		t.Error("no note about reset forms")
	}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.Location.URL, "/forgot") {
			t.Errorf("reset form tested without --username: %v", f.Evidence.Data)
		}
	}
}

func TestUserEnumIsIntrusive(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	seed := enginetest.Seed{Forms: []facts.Form{form(srv.URL, "/", "/login-msg", loginFields)}}
	sel := engine.Selection{MaxIntrusiveness: engine.Safe}
	run, skipped, _ := sel.Select([]engine.Check{seed, auth.UserEnum{}})
	if len(run) != 1 || len(skipped) != 1 {
		t.Errorf("user enumeration must require --level intrusive (run %d, skipped %d)", len(run), len(skipped))
	}
}

// disclosed publishes usernames the site disclosed, as apps.wordpress does.
type disclosed []string

func (disclosed) Meta() engine.Meta {
	return engine.Meta{ID: "test.usernames", Name: "usernames", Description: "test fixture", Phase: engine.PhaseAnalysis}
}

func (d disclosed) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.Usernames, d...)
	return nil
}

// TestUserEnumWordPress: WordPress's sign-in form ("log" for the username)
// needs the test cookie its page sets, or every attempt gets the same
// "cookies are blocked" error; its account (labadmin) isn't a common name,
// but the site disclosed it.
func TestUserEnumWordPress(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /wp-login.php", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "wordpress_test_cookie", Value: "WP Cookie check", Path: "/"}) //nolint:gosec,nolintlint // test fixture; gosec flags it only sometimes
		fmt.Fprint(w, `<form name="loginform" id="loginform" method="post"></form>`)
	})
	mux.HandleFunc("POST /wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		u := r.PostFormValue("log")
		switch {
		case !strings.Contains(r.Header.Get("Cookie"), "wordpress_test_cookie="):
			fmt.Fprint(w, `<div id="login_error">Error: Cookies are blocked or not supported by your browser.</div>`)
		case u == "labadmin":
			fmt.Fprintf(w, `<div id="login_error">Error: The password you entered for the username %s is incorrect.</div>`, u) //nolint:gosec,nolintlint // test fixture; gosec flags it only sometimes
		default:
			fmt.Fprintf(w, `<div id="login_error">Error: The username %s is not registered on this site.</div>`, u) //nolint:gosec,nolintlint // test fixture; gosec flags it only sometimes
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f := form(srv.URL, "/wp-login.php", "/wp-login.php", []htmlx.Field{
		{Name: "log", Type: "text"}, {Name: "pwd", Type: "password"}, {Name: "wp-submit", Type: "submit", Value: "Log In"},
		{Name: "testcookie", Type: "hidden", Value: "1"}})
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Forms: []facts.Form{f}}, disclosed{"labadmin"}, auth.UserEnum{})
	if fs := enginetest.Find(rep, "auth.user-enum.response"); len(fs) != 1 || fs[0].Evidence.Data["username"] != "labadmin" {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}
