package xss_test

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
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
	// Quotes and angle brackets escaped, backslashes not: \' ends the string.
	"/js-quote-only": func(q string) string {
		return "<script>var q = '" + quoteAngles.Replace(q) + "';</script>"
	},
}

var quoteAngles = strings.NewReplacer(`'`, `\'`, `"`, `\"`, "<", `\x3c`, ">", `\x3e`)

var vulnerable = map[string]string{
	"/text":           "html",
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
