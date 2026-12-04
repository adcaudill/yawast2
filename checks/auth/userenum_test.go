package auth_test

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, status int, msg string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "<html>\n<form><input name=csrf value=%s></form>\n<p>%s</p>\n</html>", token(), msg) //nolint:gosec // test fixture
	}
	// Different messages for known and unknown users.
	mux.HandleFunc("POST /login-msg", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("username") == "admin" {
			page(w, 401, "Incorrect password.")
			return
		}
		page(w, 401, "No such account.")
	})
	// Same message; known users are slower.
	mux.HandleFunc("POST /login-timing", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("username") == "admin" {
			time.Sleep(80 * time.Millisecond)
		}
		page(w, 401, "Invalid username or password.")
	})
	// Uniform: same message, same work for everyone.
	mux.HandleFunc("POST /login-safe", func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(30 * time.Millisecond)
		page(w, 401, "Invalid username or password.")
	})
	// Only a configured account exists.
	mux.HandleFunc("POST /login-custom", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("username") == "jsmith" {
			page(w, 401, "Incorrect password.")
			return
		}
		page(w, 401, "No such account.")
	})
	mux.HandleFunc("POST /forgot", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("email") == "admin" {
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

func TestUserEnum(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	seed := enginetest.Seed{Forms: []facts.Form{
		form(srv.URL, "/", "/login-msg", loginFields),
		form(srv.URL, "/", "/login-timing", loginFields),
		form(srv.URL, "/", "/login-safe", loginFields),
		form(srv.URL, "/", "/login-custom", loginFields),
		form(srv.URL, "/account/forgot-password", "/forgot", []htmlx.Field{{Name: "email", Type: "email"}}),
		form(srv.URL, "/contact", "/contact", []htmlx.Field{{Name: "name", Type: "text"}, {Name: "message", Type: "textarea"}}),
	}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Usernames: []string{"jsmith"}}, seed, auth.UserEnum{})

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path] = f
	}
	want := map[string]struct{ rule, user string }{
		"/login-msg":    {"auth.user-enum.response", "admin"},
		"/login-timing": {"auth.user-enum.timing", "admin"},
		"/login-custom": {"auth.user-enum.response", "jsmith"},
		"/forgot":       {"auth.user-enum.response", "admin"},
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
