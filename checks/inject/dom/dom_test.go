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
	// Other sinks.
	"/lang?lang=en":                     `document.cookie = "lang=" + new URLSearchParams(location.search).get("lang") + "; path=/";`,
	"/theme":                            `var t = decodeURIComponent(location.hash.slice(1)); if (t) { localStorage.setItem("theme", t); }`,
	"/live?server=chat.example.invalid": `var h = new URLSearchParams(location.search).get("server"); try { new WebSocket("wss://" + h + "/feed"); } catch (e) {}`,
	"/domain":                           `var d = decodeURIComponent(location.hash.slice(1)); if (d) { try { document.domain = d; } catch (e) {} }`,
	// Web messages: no sender check; a sender check; and no way for another
	// site to send one (no framing, COOP severs openers).
	"/widget":         `window.addEventListener("message", function (e) { document.getElementById("o").innerHTML = e.data; });`,
	"/widget-checked": `window.addEventListener("message", function (e) { if (e.origin !== location.origin) return; document.getElementById("o").innerHTML = e.data; });`,
	"/widget-sealed":  `/* sealed */ window.addEventListener("message", function (e) { document.getElementById("o").innerHTML = e.data; });`,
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
			if path == "/widget-sealed" {
				w.Header().Set("X-Frame-Options", "DENY")
				w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			}
			fmt.Fprintf(w, `<html><body><div id="o"></div><script>%s</script></body></html>`, script)
		})
	}
	// DVWA's DOM XSS: a GET form's submission (which the crawl doesn't
	// fetch) sets default=, which the script writes into a <select>, where
	// an <img> alone is dropped.
	links = append(links, `<a href="/select">x</a>`)
	mux.HandleFunc("/select", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><form method="GET"><select name="default"><script>
if (document.location.href.indexOf("default=") >= 0) {
  var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
  document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
}
document.write("<option value='English'>English</option>");
</script></select><input type="submit" value="Select"></form></body></html>`)
	})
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
	t.Parallel()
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
	t.Parallel()
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, dom.Static{})
	want := map[string]string{
		"/hash-decode": "inject.xss.dom.flow", "/hash-raw": "inject.xss.dom.flow", "/search": "inject.xss.dom.flow",
		"/eval": "inject.xss.dom.flow", "/hashchange": "inject.xss.dom.flow", "/redirect": "inject.redirect.dom.flow",
		"/hash-redirect": "inject.redirect.dom.flow", "/csp": "inject.xss.dom.flow",
		"/lang": "inject.dom.cookie.flow", "/theme": "inject.dom.storage.flow", "/live": "inject.dom.websocket-url.flow",
		"/domain": "inject.dom.document-domain.flow", "/widget": "inject.xss.dom.flow", "/widget-sealed": "inject.xss.dom.flow",
		"/select": "inject.xss.dom.flow",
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
	t.Parallel()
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
		"/lang": "inject.dom.cookie", "/theme": "inject.dom.storage", "/live": "inject.dom.websocket-url",
		"/domain": "inject.dom.document-domain", "/widget": "inject.xss.dom", "/select": "inject.xss.dom",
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
