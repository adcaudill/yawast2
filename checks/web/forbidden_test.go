package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// TestForbiddenBypass: a rule that matches /admin as written (the app
// serves /admin/ too), a loopback-only page that trusts X-Forwarded-For,
// and a front end that honours X-Original-URL are bypassed; a page behind
// a catch-all route that answers anything, and one forbidden every way,
// aren't reported.
func TestForbiddenBypass(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		if r.Header.Get("X-Original-URL") == "/console" {
			fmt.Fprint(w, "<html><body><h1>Console</h1><p>Jobs: 4 running</p></body></html>")
			return
		}
		switch {
		case path == "/admin":
			http.Error(w, "Forbidden by the front end", http.StatusForbidden)
		case path == "/admin/":
			fmt.Fprint(w, "<html><body><h1>Administration</h1><p>Users: 12</p></body></html>")
		case path == "/internal":
			if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
				fmt.Fprint(w, "<html><body><h1>Internal status</h1><p>Queue depth 3</p></body></html>")
				return
			}
			http.Error(w, "Forbidden: internal only", http.StatusForbidden)
		case path == "/console":
			http.Error(w, "Forbidden", http.StatusForbidden)
		case path == "/vault" || strings.HasPrefix(path, "/vault"):
			http.Error(w, "Forbidden", http.StatusForbidden)
		case path == "/manage/index%0A" || path == "/manage/index%0a":
			// Spring Security's regex matcher missed the line feed; the
			// application trims the name.
			fmt.Fprint(w, "<html><body><h1>Management</h1><p>Nodes: 7</p></body></html>")
		case path == "/manage/index":
			http.Error(w, "Forbidden", http.StatusForbidden)
		case path == "/app/secret":
			http.Error(w, "Forbidden", http.StatusForbidden)
		case strings.HasPrefix(path, "/app/"):
			// A catch-all route: any other path under /app/ gets the shell.
			fmt.Fprint(w, "<html><body><div id=app>Loading...</div></body></html>")
		case path == "/":
			fmt.Fprint(w, "<html><body><h1>Home</h1></body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe,
		fetchPages{[]string{"/admin", "/internal", "/console", "/vault", "/app/secret", "/manage/index"}}, Forbidden{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleForbiddenBypass) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["technique"]
	}
	if got["/admin"] != "trailing slash" || got["/internal"] != "loopback client address" || got["/console"] != "X-Original-URL" ||
		got["/manage/index"] != "encoded line feed" || len(got) != 4 {
		t.Errorf("findings: %v", got)
	}
}

// TestForbiddenBypassPrefixes: pages refused by a redirect to sign in, or
// by a rule that matches the path as written, are reached through an open
// directory and ../ (TeamCity's /res/), a leading /. (Shiro's
// CVE-2010-3863), and a segment and ..; (CVE-2020-1957); a redirect to a
// page that isn't a sign-in isn't a refusal.
func TestForbiddenBypassPrefixes(t *testing.T) {
	t.Parallel()
	page := func(w http.ResponseWriter, title string) {
		fmt.Fprintf(w, "<html><body><h1>%s</h1><p>Rows: 9</p></body></html>", title)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path := r.URL.EscapedPath(); path {
		case "/":
			fmt.Fprint(w, `<html><body><h1>Home</h1><link rel=stylesheet href="/res/site.css"></body></html>`)
		case "/res/site.css":
			fmt.Fprint(w, "body{color:#333}")
		case "/diagnostics":
			http.Redirect(w, r, "/login.html", http.StatusFound)
		case "/res/../diagnostics":
			page(w, "Diagnostics")
		case "/panel":
			http.Error(w, "Forbidden", http.StatusForbidden)
		case "/./panel":
			page(w, "Panel")
		case "/settings":
			http.Redirect(w, r, "/login;jsessionid=AB12", http.StatusFound)
		case "/yw/..;/settings":
			page(w, "Settings")
		case "/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/res/../moved", "/./moved", "/yw/..;/moved", "/moved/":
			page(w, "Moved")
		case "/login.html", "/login":
			fmt.Fprint(w, `<html><body><form method=post><input name=u><input type=password name=p></form></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe,
		fetchAll{[]string{"/", "/res/site.css", "/diagnostics", "/panel", "/settings", "/moved"}}, Forbidden{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleForbiddenBypass) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["technique"]
	}
	if got["/diagnostics"] != "open directory /res/../" || got["/panel"] != "leading /." ||
		got["/settings"] != "leading segment and ..;" || len(got) != 3 {
		t.Errorf("findings: %v", got)
	}
}

// fetchAll records the paths' answers as pages, redirects included (as the
// crawl does).
type fetchAll struct{ paths []string }

func (fetchAll) Meta() engine.Meta {
	return engine.Meta{ID: "test.fetch-all", Name: "fetch", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (f fetchAll) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range f.paths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.Target.String()+strings.TrimPrefix(p, "/"), nil)
		if err != nil {
			return err
		}
		if ex, err := env.HTTP.Do(req); err == nil {
			engine.Append(env.KB, facts.Pages, ex)
		}
	}
	return nil
}
