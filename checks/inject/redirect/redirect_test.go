package redirect_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/redirect"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// sameSite accepts only relative paths, rejecting "//host" and "/\host".
func sameSite(v string) string {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, `/\`) {
		return "/"
	}
	return v
}

// prefixCheck is a common broken validation: the URL must start with the
// site's own origin, which "https://site@evil/" and "https://site.evil/" pass.
func prefixCheck(site string) func(string) string {
	return func(v string) string {
		if strings.HasPrefix(v, site) || strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && !strings.HasPrefix(v, `/\`) {
			return v
		}
		return "/"
	}
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	var site string
	type handler struct {
		path, param string
		respond     func(w http.ResponseWriter, r *http.Request, v string)
	}
	location := func(filter func(string) string) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, v string) {
			http.Redirect(w, r, filter(v), http.StatusFound)
		}
	}
	raw := func(w http.ResponseWriter, _ *http.Request, v string) { // no path cleaning, as many frameworks
		w.Header().Set("Location", v)
		w.WriteHeader(http.StatusFound)
	}
	handlers := []handler{
		{"/go", "url", raw},
		{"/login", "next", location(sameSite)},
		{"/out", "to", func(w http.ResponseWriter, _ *http.Request, v string) {
			fmt.Fprintf(w, `<html><head><meta http-equiv="refresh" content="0; url=%s"></head></html>`, html.EscapeString(v))
		}},
		{"/refresh", "q", func(w http.ResponseWriter, _ *http.Request, v string) { // no url=, and a bare "/" value
			fmt.Fprintf(w, `<html><head><meta http-equiv=refresh content="0;%s"></head></html>`, html.EscapeString(v))
		}},
		{"/js", "dest", func(w http.ResponseWriter, _ *http.Request, v string) {
			fmt.Fprintf(w, `<html><script>window.location.href = "%s";</script></html>`, strings.ReplaceAll(v, `"`, `\"`))
		}},
		{"/prefix", "return_url", func(w http.ResponseWriter, r *http.Request, v string) { raw(w, r, prefixCheck(site)(v)) }},
		{"/protocol-relative", "r", func(w http.ResponseWriter, r *http.Request, v string) {
			if strings.HasPrefix(v, "http") { // blocks absolute URLs only
				v = "/"
			}
			raw(w, r, v)
		}},
		{"/echo", "url", func(w http.ResponseWriter, _ *http.Request, v string) { // reflected, not a redirect
			fmt.Fprintf(w, `<html><a href="%s">continue</a></html>`, html.EscapeString(v))
		}},
		{"/search", "q", raw}, // not a redirect-like name or value: tested with the plain URL only
	}
	var links []string
	for _, h := range handlers {
		h := h
		value := "/home"
		if h.path == "/refresh" {
			value = "/"
		}
		links = append(links, fmt.Sprintf(`<a href="%s?%s=%s">x</a>`, h.path, h.param, url.QueryEscape(value)))
		mux.HandleFunc(h.path, func(w http.ResponseWriter, r *http.Request) { h.respond(w, r, r.URL.Query().Get(h.param)) })
	}
	links[len(links)-1] = `<a href="/search?q=shoes">x</a>`
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Join(links, "\n")) })
	srv := httptest.NewServer(mux)
	site = srv.URL
	return srv
}

func TestOpenRedirect(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, redirect.Check{})
	want := map[string]string{
		"/go": "Location header", "/out": "meta refresh", "/refresh": "meta refresh", "/js": "script", "/prefix": "Location header", "/protocol-relative": "Location header",
		"/search": "Location header", // any parameter, as yawast-ng tested
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[path] = f.Evidence.Data["redirect"]
		if f.Evidence.Payload == "" || f.Evidence.Highlight == "" {
			t.Errorf("%s: missing evidence", path)
		}
	}
	for path, how := range want {
		if got[path] != how {
			t.Errorf("%s: %q, want %q", path, got[path], how)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("false positive: %s", path)
		}
	}
}

// TestNotASinkNotEvaded: a parameter named like a redirect's that the page
// never redirects to gets the plain URL and the same-site probe, not the
// evasions; one that is a sink still gets them, and is found through one.
func TestNotASinkNotEvaded(t *testing.T) {
	var mu sync.Mutex
	sent := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/done", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent["/done"]++
		mu.Unlock()
		fmt.Fprint(w, "<p>Thanks.</p>")
	})
	// Redirects only to targets starting with the site's origin: the plain
	// URL fails, origin@host gets through.
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("next"); strings.HasPrefix(v, "http://"+r.Host) {
			http.Redirect(w, r, v, http.StatusFound)
			return
		}
		fmt.Fprint(w, "<p>Not allowed.</p>")
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<a href="/done?next=/home">d</a><a href="/go?next=http://%s/home">g</a>`, r.Host)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, redirect.Check{})
	mu.Lock()
	defer mu.Unlock()
	if sent["/done"] > 3 { // crawled once, the plain URL, the probe
		t.Errorf("%d requests to a parameter that is no redirect's target", sent["/done"])
	}
	if f := enginetest.Find(rep, "inject.redirect.open"); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/go") {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

// TestGuardedRedirect: a redirect through a form with an anti-forgery
// token is found under the low rule, not the open one.
func TestGuardedRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /prefs", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("_token") != "tok" {
			http.Error(w, "expired", 419)
			return
		}
		http.Redirect(w, r, r.FormValue("_return"), http.StatusFound)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/prefs"><input type="hidden" name="_token" value="tok">`+
			`<input type="hidden" name="_return" value="/home"><button>Save</button></form>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, redirect.Check{})
	if f := enginetest.Find(rep, "inject.redirect.open.form"); len(f) != 1 || len(enginetest.Find(rep, "inject.redirect.open")) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

func TestPathRedirect(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.EscapedPath()
			if strings.HasPrefix(p, "//") && !strings.HasSuffix(p, "/") {
				loc := "/%2F" + p[2:] + "/" // Django 2.0.8
				if vulnerable {
					loc = p + "/" // Django 2.0.7: //host/
				}
				http.Redirect(w, r, loc, http.StatusMovedPermanently)
				return
			}
			fmt.Fprint(w, "<html>Hello, world.</html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, redirect.Check{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].Location.ParameterIn == "path"
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}

// TestPathRedirectTrailingSlash: a handler stripping a trailing slash
// (Jupyter Notebook's TrailingSlashHandler before 6.1.5, CVE-2020-26215)
// sends //host/ to //host; 6.1.5 strips the leading slashes too.
func TestPathRedirectTrailingSlash(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.EscapedPath()
			if len(p) > 1 && strings.HasSuffix(p, "/") {
				loc := "/" + strings.Trim(p, "/") // 6.1.5
				if vulnerable {
					loc = strings.TrimRight(p, "/") // 6.1.4
				}
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
				return
			}
			fmt.Fprint(w, "<html>Hello, world.</html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, redirect.Check{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].Location.ParameterIn == "path"
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}

// TestPathRedirectDirectory: a server that resolves //<host>/%2e%2e/<dir>
// to the directory, and redirects to add its slash writing the path as it
// was asked for (Tomcat's default servlet before 9.0.12, CVE-2018-11784),
// is found through a directory of the pages it served; the fixed server
// writes one slash. Only resolved directories redirect: the root and
// //<host> alone are answered as they are.
func TestPathRedirectDirectory(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := r.URL.EscapedPath()
			clean := path.Clean(strings.ReplaceAll(raw, "%2e", "."))
			switch {
			case clean == "/docs/guide" && !strings.HasSuffix(raw, "/"):
				asked = append(asked, raw)
				loc := raw + "/"
				if !vulnerable {
					loc = "/" + strings.TrimLeft(loc, "/")
				}
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
			case raw == "/":
				fmt.Fprint(w, `<html><a href="/docs/guide/intro.html">Intro</a></html>`)
			case raw == "/docs/guide/intro.html":
				fmt.Fprint(w, "<html>Intro</html>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, redirect.Check{})
		srv.Close()
		fs := enginetest.Find(rep, "inject.redirect.open")
		got := len(fs) == 1 && strings.HasSuffix(fs[0].Evidence.Payload, "/%2e%2e/docs/guide")
		if got != vulnerable || len(asked) == 0 {
			t.Errorf("vulnerable %v: %v (asked %v)", vulnerable, fs, asked)
		}
	}
}

// TestRefererRedirect: a language switch that redirects back to the
// Referer as given (Koa's ctx.redirect('back') before 2.16.2), and one
// that checks only that it doesn't start with a scheme, so //host passes
// (2.16.2), are found by resending the redirect with a Referer of a marker
// host; one that keeps the redirect on the site isn't.
func TestRefererRedirect(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		back func(ref string) string
		want string
	}{
		{"as given", func(ref string) string { return ref }, "https://"},
		{"relative only", func(ref string) string {
			if strings.HasPrefix(ref, "/") {
				return ref
			}
			return "/"
		}, "//"},
		{"same site", func(ref string) string { return "/" }, ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/lang" {
				loc := "/"
				if ref := r.Header.Get("Referer"); ref != "" {
					loc = tt.back(ref)
				}
				http.Redirect(w, r, loc, http.StatusFound)
				return
			}
			fmt.Fprint(w, `<html><a href="/lang?l=fr">Français</a></html>`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, redirect.Check{})
		srv.Close()
		var got string
		for _, f := range enginetest.Find(rep, "inject.redirect.open") {
			if f.Location.Parameter == "Referer" {
				got = strings.TrimPrefix(f.Evidence.Payload, "Referer: ")
			}
		}
		if (tt.want == "") != (got == "") || !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: %q", tt.name, got)
		}
	}
}
