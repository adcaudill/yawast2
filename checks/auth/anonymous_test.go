package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestAnonymousAccess: in an admin area whose pages send a visitor without
// the session to sign in, the one that forgot to is reported; so is an
// account page served the same without the session. A public page, and a
// public profile whose navigation changes when signed in, aren't.
func TestAnonymousAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed := false
		if c, err := r.Cookie("sid"); err == nil && c.Value == "good" {
			signed = true
		}
		nav := `<nav><a href="/login">Sign in</a></nav>`
		if signed {
			nav = `<nav>alice@example.com <a href="/logout">Sign out</a></nav>`
		}
		page := func(body string) { fmt.Fprint(w, "<html><body>"+nav+body+"</body></html>") } //nolint:gosec // a test server
		switch r.URL.Path {
		case "/admin/users", "/admin/settings", "/admin/audit":
			if !signed {
				http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusFound) //nolint:gosec // a test server
				return
			}
			page("<h1>" + r.URL.Path + "</h1>")
		case "/admin/export":
			// The check forgotten: the signed-in page, to anyone.
			fmt.Fprint(w, `<html><body><nav>alice@example.com <a href="/logout">Sign out</a></nav><h1>Export</h1></body></html>`)
		case "/account":
			fmt.Fprint(w, `<html><body><nav>alice@example.com <a href="/logout">Sign out</a></nav><p>Email: alice@example.com</p></body></html>`)
		case "/about":
			fmt.Fprint(w, `<html><body><h1>About us</h1></body></html>`)
		case "/profile/bob":
			page("<h1>bob</h1><p>alice@example.com follows bob</p>")
		case "/login":
			fmt.Fprint(w, `<html><body><form method="post"><input name="u"><input type="password" name="p"></form></body></html>`)
		}
	}))
	defer srv.Close()
	opts := httpx.DefaultOptions()
	opts.Cookie = "sid=good"
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("alice@example.com", "", ""))}
	rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, settings, opts,
		fetchPages{[]string{"/admin/users", "/admin/settings", "/admin/audit", "/admin/export", "/account", "/about", "/profile/bob", "/login"}},
		AnonymousAccess{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleUnauthenticated) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["why"]
	}
	if !strings.Contains(got["/admin/export"], "3 other pages under /admin/") || !strings.Contains(got["/account"], "shows the scan's account") ||
		len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
