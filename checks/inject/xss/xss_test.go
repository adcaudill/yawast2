package xss_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

var jsEscape = strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`)
var jsFull = strings.NewReplacer(`\`, `\\`, `'`, `\x27`, `"`, `\x22`, `<`, `\x3c`, `>`, `\x3e`)
var anglesOnly = strings.NewReplacer("<", "&lt;", ">", "&gt;")

// Each handler reflects q in a different context; "safe" variants encode
// correctly and must not be reported.
var handlers = map[string]func(q string) string{
	"/text":           func(q string) string { return "<p>Results for " + q + "</p>" },
	"/text-safe":      func(q string) string { return "<p>Results for " + html.EscapeString(q) + "</p>" },
	"/attr-dq":        func(q string) string { return `<input name="q" value="` + anglesOnly.Replace(q) + `">` },
	"/attr-dq-safe":   func(q string) string { return `<input name="q" value="` + html.EscapeString(q) + `">` },
	"/attr-sq":        func(q string) string { return `<input name='q' value='` + anglesOnly.Replace(q) + `'>` },
	"/attr-unquoted":  func(q string) string { return `<input name=q value=` + anglesOnly.Replace(q) + `>` },
	"/href":           func(q string) string { return `<a href="` + html.EscapeString(q) + `">link</a>` },
	"/href-safe":      func(q string) string { return `<a href="/go?to=` + html.EscapeString(q) + `">link</a>` },
	"/textarea":       func(q string) string { return "<textarea>" + q + "</textarea>" },
	"/title":          func(q string) string { return "<title>" + q + "</title>" },
	"/comment":        func(q string) string { return "<!-- debug: " + q + " -->" },
	"/script-close":   func(q string) string { return "<script>var q = '" + jsEscape.Replace(q) + "';</script>" },
	"/script-string":  func(q string) string { return "<script>var q = '" + anglesOnly.Replace(q) + "';</script>" },
	"/script-safe":    func(q string) string { return "<script>var q = '" + jsFull.Replace(q) + "';</script>" },
	"/handler":        func(q string) string { return `<button onclick="track('` + anglesOnly.Replace(q) + `')">go</button>` },
	"/encoded-angles": func(q string) string { return "<p>" + anglesOnly.Replace(q) + "</p>" },
	// Encoded for HTML, inside an event handler: the browser decodes the
	// attribute before it runs it, so &#39; ends the string.
	"/onclick-entity": func(q string) string {
		return `<button onclick="track('` + html.EscapeString(q) + `')">go</button>`
	},
	// The value without its last character, and one a stray "%" breaks too
	// (a format string), so that the character probe shows nothing.
	"/cut-short": func(q string) string { return "<p>" + q[:max(0, len(q)-1)] + "</p>" },
	"/cut-format": func(q string) string {
		if strings.Contains(q, "%") {
			return "<p>Error</p>"
		}
		return "<p>" + q[:max(0, len(q)-1)] + "</p>"
	},
	// Quotes and angle brackets escaped, backslashes not: \' ends the string.
	"/js-quote-only": func(q string) string {
		return "<script>var q = '" + quoteAngles.Replace(q) + "';</script>"
	},
}

var quoteAngles = strings.NewReplacer(`'`, `\'`, `"`, `\"`, "<", `\x3c`, ">", `\x3e`)

var vulnerable = map[string]string{
	"/text":           "html",
	"/cut-short":      "html",
	"/cut-format":     "html",
	"/attr-dq":        "attribute",
	"/attr-sq":        "attribute",
	"/attr-unquoted":  "attribute",
	"/href":           "url-attribute",
	"/textarea":       "raw-text",
	"/title":          "raw-text",
	"/comment":        "comment",
	"/script-close":   "raw-text",
	"/script-string":  "raw-text",
	"/handler":        "attribute",
	"/onclick-entity": "attribute",
	"/js-quote-only":  "raw-text",
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	var links []string
	for path, h := range handlers {
		h := h
		links = append(links, `<a href="`+path+`?q=hello">x</a>`)
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "<html><body>"+h(r.URL.Query().Get("q"))+"</body></html>")
		})
	}
	// Reflected in JSON: not an HTML context.
	links = append(links, `<a href="/api?q=hello">x</a>`)
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"q": r.URL.Query().Get("q")})
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.Join(links, "\n"))
	})
	return httptest.NewServer(mux)
}

func TestContexts(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, xss.Check{})

	got := map[string]string{}
	for _, f := range rep.Findings {
		path := strings.TrimPrefix(f.Location.URL, srv.URL)
		path, _, _ = strings.Cut(path, "?")
		got[path] = f.Evidence.Data["context"]
		if f.Evidence.Payload == "" || f.Evidence.Highlight == "" {
			t.Errorf("%s: missing payload/highlight evidence", path)
		}
	}
	for path, ctx := range vulnerable {
		if got[path] != ctx {
			t.Errorf("%s: context %q, want %q", path, got[path], ctx)
		}
	}
	for path := range got {
		if _, ok := vulnerable[path]; !ok {
			t.Errorf("false positive: %s (%s)", path, got[path])
		}
	}
}

// TestProbeSavesRequests: on a page that encodes for HTML, the probe shows
// no payload can work, and none is sent.
func TestProbeSavesRequests(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/s?q=hello">x</a>`)
			return
		}
		mu.Lock()
		hits++
		mu.Unlock()
		fmt.Fprint(w, "<html><body><p>Results for "+html.EscapeString(r.URL.Query().Get("q"))+"</p></body></html>")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, xss.Check{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", rep.Findings)
	}
	mu.Lock()
	defer mu.Unlock()
	// The crawl's visit and the probe.
	if hits != 2 {
		t.Errorf("%d requests to the page, want 2 (the crawl's and the probe)", hits)
	}
}

// TestJSONHTML: an API answering with HTML its page writes (WebGoat's
// lessons: "output": "...charged credit card: <input>"): the field with
// the server's markup and the value unescaped is XSS; a data field holding
// the value as is, or the HTML field with it escaped, isn't.
func TestJSONHTML(t *testing.T) {
	answer := func(w http.ResponseWriter, v map[string]string) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/shop?card=4111">shop</a> <a href="/data?card=4111">data</a> <a href="/safe?card=4111">safe</a>`)
	})
	mux.HandleFunc("/shop", func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]string{"feedback": "Try again.",
			"output": "Thank you for shopping.<br />We have charged credit card: " + r.URL.Query().Get("card") + "<hr />"})
	})
	mux.HandleFunc("/data", func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]string{"card": r.URL.Query().Get("card"), "status": "charged"})
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]string{"output": "We have charged credit card: " + html.EscapeString(r.URL.Query().Get("card")) + "<hr />"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, xss.Check{})
	var got []string
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got = append(got, path+" "+f.RuleID+" "+f.Evidence.Data["json_field"])
	}
	if fmt.Sprint(got) != "[/shop inject.xss.reflected output]" {
		t.Errorf("findings: %v", got)
	}
}

// TestJSONStackTrace: a JSON error's stack trace (<init> frames) isn't
// the server's HTML.
func TestJSONStackTrace(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/servers?column=id">s</a>`) })
	mux.HandleFunc("/servers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Internal Server Error",
			"trace": "java.sql.SQLSyntaxErrorException: unexpected token: " + r.URL.Query().Get("column") + "\n\tat org.hsqldb.jdbc.JDBCStatement.<init>(Unknown Source)"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, xss.Check{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

// TestPathInfo: a script that writes its own address (PATH_INFO included,
// decoded) into a link, as $_SERVER['PHP_SELF'] does (MantisBT's
// view_filters_page.php, CVE-2018-16514), is found through a segment added
// after it, without the query the crawl reached it with (a variant that
// doesn't write it); pages that aren't scripts aren't tried.
func TestPathInfo(t *testing.T) {
	var htmlTried bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body><a href="/filters.php?static=1">Filters</a> <a href="/about.html">About</a></body></html>`)
		case p == "/filters.php" || strings.HasPrefix(p, "/filters.php/"):
			if r.URL.Query().Get("static") != "" {
				fmt.Fprint(w, `<html><body>Static filters</body></html>`)
				return
			}
			fmt.Fprintf(w, `<html><body><a href="%s?for_screen=1">Simple</a></body></html>`, p)
		case strings.HasPrefix(p, "/about.html/"):
			htmlTried = true
			http.NotFound(w, r)
		case p == "/about.html":
			fmt.Fprint(w, `<html><body>About</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, xss.Check{})
	fs := enginetest.Find(rep, "inject.xss.reflected")
	if len(fs) != 1 || fs[0].Location.Parameter != "PATH_INFO" || !strings.HasPrefix(fs[0].Location.URL, srv.URL+"/filters.php/") || htmlTried {
		t.Errorf("findings: %+v (html page tried: %v)", fs, htmlTried)
	}
}

// TestSafeThenUnsafe: a page that writes the value into two links alike,
// encoded in the first and as it is in the second, is found by the second.
func TestSafeThenUnsafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/export" {
			fmt.Fprint(w, `<html><a href="/export?data=a">Export</a>`)
			return
		}
		v := r.URL.Query().Get("data")
		fmt.Fprintf(w, `<html><a href="/export?data=%s&print=1">Print</a><a href="/export?data=%s">Step 2</a>`, url.QueryEscape(v), v)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, xss.Check{})
	if f := enginetest.Find(rep, "inject.xss.reflected"); len(f) != 1 || f[0].Location.Parameter != "data" {
		t.Errorf("findings: %+v", rep.Findings)
	}
}

// TestHeaderOnEveryPage: a header the layout writes on every page is one
// finding, naming the other pages.
func TestHeaderOnEveryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><link rel="stylesheet" href="/style.css?lang=%s"><a href="/a">a</a><a href="/b">b</a>%s`,
			r.Header.Get("Accept-Language"), r.URL.Path)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, headerPoints{}, xss.Check{})
	f := enginetest.Find(rep, "inject.xss.reflected")
	if len(f) != 1 || f[0].Location.Parameter != "Accept-Language" || strings.Count(f[0].Evidence.Data["also_on"], "\n") != 1 {
		t.Errorf("findings: %+v", f)
	}
}

// headerPoints gives each page the Accept-Language header to test.
type headerPoints struct{}

func (headerPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.header-points", Name: "Header points", Description: "x", Phase: engine.PhaseDiscovery, Intrusiveness: engine.Passive}
}

func (headerPoints) Run(_ context.Context, env *engine.Env) error {
	for _, u := range []string{"/", "/a", "/b"} {
		at := *env.Target
		at.Path = u
		engine.Append(env.KB, facts.Points, inject.Point{Method: "GET", URL: &at, Location: inject.LocHeader, Name: "Accept-Language", Source: "test"})
	}
	return nil
}

// TestShownWhenRefused: a form that redirects once its fields are right, and
// writes them unescaped into the form it shows again when one is missing, is
// found by sending it incomplete.
func TestShownWhenRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, alias := r.PostFormValue("name"), r.PostFormValue("alias")
		if r.Method == http.MethodPost && name != "" {
			http.Redirect(w, r, "/done", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/done" {
			fmt.Fprint(w, "<html>Saved")
			return
		}
		fmt.Fprintf(w, `<html><form method="post" action="/company"><input name="name" value="%s"><input name="alias" value="%s"><input type="submit" value="Create"></form>`,
			html.EscapeString(name), alias)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, xss.Check{})
	if f := enginetest.Find(rep, "inject.xss.reflected"); len(f) != 1 || f[0].Location.Parameter != "alias" {
		t.Errorf("findings: %+v", rep.Findings)
	}
}

// TestQuoteEmptiesValue: a page that empties a value with a double quote in
// it, and otherwise writes it as it is, also links to itself with the value
// encoded; the link doesn't pass for the only place the value goes.
func TestQuoteEmptiesValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/member" {
			fmt.Fprint(w, `<html><a href="/member?company=a">Member</a>`)
			return
		}
		v := r.URL.Query().Get("company")
		fmt.Fprintf(w, `<html><a href="/member?company=%s&print=1">Print</a>`, url.QueryEscape(v))
		if !strings.Contains(v, `"`) {
			fmt.Fprintf(w, "<table><tr><td>%s</td></tr></table>", v)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, xss.Check{})
	if f := enginetest.Find(rep, "inject.xss.reflected"); len(f) != 1 || f[0].Location.Parameter != "company" {
		t.Errorf("findings: %+v", rep.Findings)
	}
}

// TestShownWhenDuplicate: a form that forgets what was entered when its name
// is missing, and shows it again, unescaped, when its code is taken. By
// chance, the first code the scan makes up may be.
func TestShownWhenDuplicate(t *testing.T) {
	t.Run("free", func(t *testing.T) { shownWhenDuplicate(t, false) })
	t.Run("first code taken", func(t *testing.T) { shownWhenDuplicate(t, true) })
}

func shownWhenDuplicate(t *testing.T, chance bool) {
	var mu sync.Mutex
	taken := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		alias, code := "", "CU2612-0003"
		if r.Method == http.MethodPost && r.PostFormValue("name") != "" {
			code = r.PostFormValue("code")
			mu.Lock()
			used := taken[code]
			if chance && strings.Contains(r.PostFormValue("alias"), "<") {
				used, chance = true, false
			}
			taken[code] = true
			mu.Unlock()
			if !used {
				http.Redirect(w, r, "/done", http.StatusFound)
				return
			}
			alias = r.PostFormValue("alias")
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><form method="post" action="/company"><input name="name"><input name="code" value="%s"><input name="alias" value="%s"><input type="submit" value="Create"></form>`,
			html.EscapeString(code), alias)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, xss.Check{})
	if f := enginetest.Find(rep, "inject.xss.reflected"); len(f) != 1 || f[0].Location.Parameter != "alias" {
		t.Errorf("findings: %+v", rep.Findings)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(taken) > 12 {
		t.Errorf("%d records made", len(taken))
	}
}
