package web

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/browser"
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

// apiCalls stands in for discovery.render: the API requests a rendered
// page made, with the status the browser got.
type apiCalls struct{ reqs []browser.Request }

func (apiCalls) Meta() engine.Meta {
	return engine.Meta{ID: "test.api-calls", Name: "api calls", Description: "test fixture", Phase: engine.PhaseAnalysis}
}

func (c apiCalls) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.APIRequests, c.reqs...)
	return nil
}

// TestForbiddenFirstSegmentCase: an API whose authentication matches
// "/api/v1/" as written, routed without case (Flowise before 1.8.1,
// CVE-2024-31621), answers /API/v1/... without it; the refused URL is one
// the rendered page's script requested. One that checks without case
// doesn't.
func TestForbiddenFirstSegmentCase(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			guarded := strings.HasPrefix(p, "/api/v1/")
			if fixed {
				guarded = strings.HasPrefix(strings.ToLower(p), "/api/v1/")
			}
			switch {
			case guarded:
				w.Header().Set("WWW-Authenticate", `Basic realm="app"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			case strings.EqualFold(p, "/api/v1/chatflows"):
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `[{"id":"a1","name":"Support bot","flowData":"{}"}]`)
			default:
				fmt.Fprint(w, `<html><body><div id="root"></div><script src="/app.js"></script></body></html>`)
			}
		}))
		calls := apiCalls{reqs: []browser.Request{{Method: http.MethodGet, URL: srv.URL + "/api/v1/chatflows?type=CHATFLOW",
			Page: srv.URL + "/", Status: http.StatusUnauthorized}}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, calls, Forbidden{})
		srv.Close()
		found := enginetest.Find(rep, "http.forbidden.bypass")
		if got := len(found) == 1 && found[0].Evidence.Data["technique"] == "upper case first segment"; got == fixed {
			t.Errorf("fixed %v: %+v", fixed, found)
		}
	}
}

// TestForbiddenSpaceSegment: a guard on /admin/* that trims a segment of
// spaces away (Shiro before 1.7.1, CVE-2020-17523) lets /admin/%20 through
// while a sibling that doesn't exist is refused: reported. Where the
// sibling isn't refused either, nothing is (the directory isn't guarded).
func TestForbiddenSpaceSegment(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := r.URL.EscapedPath()
			last := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/admin/"))
			switch {
			case raw == "/":
				fmt.Fprint(w, `<html><a href="/admin/settings">Settings</a></html>`)
			case raw == "/login":
				fmt.Fprint(w, "<html><form><input name=username><input type=password name=password></form></html>")
			case strings.HasPrefix(raw, "/admin/") && guarded && last != "":
				http.Redirect(w, r, "/login", http.StatusFound)
			case strings.HasPrefix(raw, "/admin/") && raw == "/admin/settings":
				http.Redirect(w, r, "/login", http.StatusFound)
			case strings.HasPrefix(raw, "/admin/"):
				fmt.Fprintf(w, "<html><h1>Administration: %s</h1></html>", r.URL.Path[len("/admin/"):])
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, Forbidden{})
		srv.Close()
		var got bool
		for _, f := range enginetest.Find(rep, "http.forbidden.bypass") {
			got = got || f.Evidence.Data["technique"] == "a segment of spaces"
		}
		if got != guarded {
			t.Errorf("guarded %v: reported %v", guarded, got)
		}
	}
}

// badHostServer serves handler over raw TCP: net/http's server refuses a
// malformed Host header itself, as a Starlette app doesn't. handler sees
// the request as parsed (its Host as sent).
func badHostServer(t *testing.T, handler func(r *http.Request) (int, string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					r, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, r.Body)
					status, body := handler(r)
					fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s",
						status, http.StatusText(status), len(body), body)
					if r.Close {
						return
					}
				}
			}(c)
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

// TestForbiddenBadHost: an app that lets public paths through by the URL it
// builds from the Host header (Starlette before 1.0.1, CVE-2026-48710)
// serves /admin with "/?yw=" after the host; one that ignores the Host
// header's path doesn't.
func TestForbiddenBadHost(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		u := badHostServer(t, func(r *http.Request) (int, string) {
			// request.url's path, as Starlette 1.0.0 builds it.
			seen := r.URL.Path
			if vulnerable {
				if pu, err := url.Parse("http://" + r.Host + r.URL.RequestURI()); err == nil {
					seen = pu.Path
				}
			}
			public := seen == "/" || seen == "/login" || seen == "/health"
			switch {
			case !public:
				return http.StatusUnauthorized, `{"detail":"Not authenticated"}`
			case r.URL.Path == "/":
				return http.StatusOK, `<html><a href="/admin">Admin</a></html>`
			case r.URL.Path == "/admin":
				return http.StatusOK, `{"users":["labadmin"]}`
			default:
				return http.StatusNotFound, "not found"
			}
		})
		rep := enginetest.Run(t, u, engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Forbidden{})
		fs := enginetest.Find(rep, "http.forbidden.bypass")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
			continue
		}
		if vulnerable && !strings.HasPrefix(fs[0].Evidence.Data["technique"], "path in the Host header") {
			t.Errorf("technique %q", fs[0].Evidence.Data["technique"])
		}
	}
}

// TestForbiddenHEAD: a page whose constraint names only GET and POST (JBoss
// EAP's JMX console, CVE-2010-0738) answers HEAD with the page's length;
// one that constrains every method refuses it.
func TestForbiddenHEAD(t *testing.T) {
	t.Parallel()
	const page = `<html><title>JBoss JMX Management Console</title><body>` + "mbeans" + `</body></html>`
	for _, vulnerable := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<html><a href="/jmx-console/">console</a></html>`)
		})
		mux.HandleFunc("/jmx-console/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/jmx-console/" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodHead && vulnerable {
				w.Header().Set("Content-Length", fmt.Sprint(len(page)))
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="JBoss JMX Console"`)
			http.Error(w, "<html>401 Unauthorized</html>", http.StatusUnauthorized)
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Forbidden{})
		srv.Close()
		fs := enginetest.Find(rep, "http.forbidden.bypass")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
			continue
		}
		if vulnerable && fs[0].Evidence.Data["technique"] != "HEAD method" {
			t.Errorf("technique %q", fs[0].Evidence.Data["technique"])
		}
	}
}

// TestForbiddenRootChanging: a site whose home page lists the latest
// activity, changed as the scan goes (BookStack's, while the scan's other
// checks write), and that ignores X-Original-URL: the root's page, a few
// lines different, is no bypass of a refused /.htaccess.
func TestForbiddenRootChanging(t *testing.T) {
	t.Parallel()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ".htaccess") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// The first two alike (the check's own fetches of the root), then
		// a new entry with each.
		i := max(0, n.Add(1)-2)
		var b strings.Builder
		b.WriteString("<html><body><h1>Shelves</h1>\n")
		for j := range 40 {
			fmt.Fprintf(&b, "<p>A book about topic %d, with its description.</p>\n", j)
		}
		b.WriteString("<h2>Recent activity</h2>\n")
		for j := range i + 1 {
			fmt.Fprintf(&b, "<li>scan created <a href=\"/books/yw%d\">page yw%d</a></li>\n", i-j, i-j)
			if j == 4 {
				break
			}
		}
		b.WriteString("</body></html>")
		_, _ = w.Write([]byte(b.String()))
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, fetchPages{[]string{"/.htaccess"}}, Forbidden{})
	for _, f := range enginetest.Find(rep, ruleForbiddenBypass) {
		t.Errorf("the root's changing page reported as a bypass: %s %v", f.Location.URL, f.Evidence.Data)
	}
}
