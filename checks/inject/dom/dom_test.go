package dom_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/dom"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// pages are the test app's pages: path (with query) and inline script.
var pages = map[string]string{
	"/hash-decode": `document.getElementById("o").innerHTML = decodeURIComponent(location.hash.slice(1));`,
	// Browsers percent-encode < in the fragment, so this is not exploitable
	// in Chrome: static analysis reports it, the browser does not.
	"/hash-raw":        `document.getElementById("o").innerHTML = location.hash.slice(1);`,
	"/search?q=shoes":  `document.write("<p>" + new URLSearchParams(location.search).get("q") + "</p>");`,
	"/eval":            `var cfg = decodeURIComponent(location.hash.slice(1)); if (cfg) { eval(cfg); }`,
	"/hashchange":      `window.addEventListener("hashchange", function () { document.getElementById("o").innerHTML = "<b>" + decodeURIComponent(location.hash.slice(1)); });`,
	"/redirect?next=/": `var n = new URLSearchParams(location.search).get("next"); if (n && n !== "/") { window.location = n; }`,
	"/hash-redirect":   `var t = location.hash.slice(1); if (t) { location.assign(t); }`,
	"/safe":            `document.getElementById("o").textContent = decodeURIComponent(location.hash.slice(1));`,
	"/csp":             `/* same sink as /hash-decode */ document.getElementById("o").innerHTML = decodeURIComponent(location.hash.slice(1));`,
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	var links []string
	for p, script := range pages {
		path, _, _ := strings.Cut(p, "?")
		links = append(links, `<a href="`+p+`">x</a>`)
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			if path == "/csp" {
				w.Header().Set("Content-Security-Policy", "script-src 'self' 'sha256-"+cspHash(script)+"'")
			}
			fmt.Fprintf(w, `<html><body><div id="o"></div><script>%s</script></body></html>`, script)
		})
	}
	sort.Strings(links)
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Join(links, "\n")) })
	return httptest.NewServer(mux)
}

func found(rep *finding.Report, srv *httptest.Server) map[string]string {
	got := map[string]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[path] += f.RuleID + " "
	}
	for k, v := range got {
		got[k] = strings.TrimSpace(v)
	}
	return got
}

func TestStaticSharedLayout(t *testing.T) {
	script := `document.getElementById("o").innerHTML = location.hash.slice(1);`
	mux := http.NewServeMux()
	for _, p := range []string{"/a", "/b", "/c"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `<html><div id="o"></div><script>%s</script></html>`, script)
		})
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, dom.Static{})
	if len(rep.Findings) != 1 || rep.Findings[0].Evidence.Data["pages"] != "3" {
		t.Errorf("one finding for the layout script, on 3 pages: %+v", rep.Findings)
	}
}

func TestStatic(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, dom.Static{})
	want := map[string]string{
		"/hash-decode": "inject.xss.dom.flow", "/hash-raw": "inject.xss.dom.flow", "/search": "inject.xss.dom.flow",
		"/eval": "inject.xss.dom.flow", "/hashchange": "inject.xss.dom.flow", "/redirect": "inject.redirect.dom.flow",
		"/hash-redirect": "inject.redirect.dom.flow", "/csp": "inject.xss.dom.flow",
	}
	got := found(rep, srv)
	for p, rule := range want {
		if got[p] != rule {
			t.Errorf("%s: %q, want %q", p, got[p], rule)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("false positive: %s %s", p, got[p])
		}
	}
}

func TestBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := newApp()
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{}, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2},
		dom.Browser{})
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "no Chrome") {
				t.Skip(n)
			}
			t.Logf("note: %s", n)
		}
	}
	want := map[string]string{
		"/hash-decode": "inject.xss.dom", "/search": "inject.xss.dom", "/eval": "inject.xss.dom", "/hashchange": "inject.xss.dom",
		"/redirect": "inject.redirect.dom", "/hash-redirect": "inject.redirect.dom", "/csp": "inject.xss.dom",
	}
	got := found(rep, srv)
	for p, rule := range want {
		if got[p] != rule {
			t.Errorf("%s: %q, want %q", p, got[p], rule)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("false positive: %s %s", p, got[p])
		}
	}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		wantConf := finding.ConfidenceCertain
		if path == "/csp" {
			wantConf = finding.ConfidenceFirm // the CSP stops the payload running
		}
		if f.Confidence != wantConf {
			t.Errorf("%s: confidence %v, want %v (%v)", path, f.Confidence, wantConf, f.Evidence.Data)
		}
	}
}
