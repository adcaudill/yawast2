package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
)

// debugSite answers as the lab's tools do (test/labs/debug-tools).
func debugSite(tool string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		page := `<html><head><title>Shop</title></head><body><h1>Shop</h1></body></html>`
		switch tool {
		case "symfony", "symfony-locked":
			if strings.HasPrefix(r.URL.Path, "/_profiler/") {
				if tool == "symfony-locked" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, `<html><head><title>Symfony Profiler</title></head><body id="collector-content"></body></html>`)
				return
			}
			h.Set("X-Debug-Token", "c5a3b1")
			h.Set("X-Debug-Token-Link", "http://"+r.Host+"/_profiler/c5a3b1")
		case "clockwork":
			if strings.HasPrefix(r.URL.Path, "/__clockwork/") {
				fmt.Fprint(w, `{"id":"1797214962-3521-1798397344","controller":"Closure","databaseQueries":[]}`)
				return
			}
			h.Set("X-Clockwork-Id", "1797214962-3521-1798397344")
			h.Set("X-Clockwork-Version", "5.3.5")
		case "debugbar":
			if r.URL.Path == "/_debugbar/open" && r.URL.Query().Get("id") == "01M9S5R0QTFY8DTPAXJJ2SGWS2" {
				fmt.Fprint(w, `{"__meta":{"id":"01M9S5R0QTFY8DTPAXJJ2SGWS2","method":"GET"}}`)
				return
			}
			h.Set("phpdebugbar-id", "01M9S5R0QTFY8DTPAXJJ2SGWS2")
		case "miniprofiler":
			if r.URL.Path == "/mini-profiler-resources/results" {
				fmt.Fprint(w, `{"Id":"otm059xndkbxun50hqo8","Name":"/","Root":{"Name":"GET /"}}`)
				return
			}
			h.Set("X-MiniProfiler-Ids", "otm059xndkbxun50hqo8")
		case "djdt":
			if r.URL.Path == "/__debug__/render_panel/" && r.URL.Query().Get("store_id") == "a1b2c3d4e5f6" {
				fmt.Fprint(w, `{"content":"<table>SECRET_KEY ...</table>","scripts":[]}`)
				return
			}
			page = `<html><head><title>Shop</title></head><body><h1>Shop</h1><div id="djDebug" class="djdt-hidden" ` +
				`data-store-id="a1b2c3d4e5f6" data-render-panel-url="/__debug__/render_panel/"></div></body></html>`
		case "chromelogger":
			h.Set("X-ChromeLogger-Data", base64.StdEncoding.EncodeToString(
				[]byte(`{"version":"4.1.0","columns":["log","backtrace","type"],"rows":[[["Loaded user",{"id":42}],"index.php : 6",""]]}`)))
		case "firephp":
			if r.Header.Get("X-FirePHP-Version") != "" {
				h.Set("X-Wf-Protocol-1", "http://meta.wildfirehq.org/Protocol/JsonStream/0.2")
				h.Set("X-Wf-1-1-1-1", `45|[{"Type":"LOG","Label":"Loaded user"},{"id":42}]|`)
				h.Set("X-Wf-1-1-1-2", `30|[{"Type":"INFO"},"DB host: db"]|`)
			}
		}
		fmt.Fprint(w, page)
	})
}

func TestDebugTools(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ tool, want string }{
		{"symfony", "app.symfony.profiler Symfony profiler"},
		{"symfony-locked", "http.debug.toolbar Symfony profiler"},
		{"clockwork", "http.debug.data-readable Clockwork"},
		{"debugbar", "http.debug.data-readable PHP DebugBar"},
		{"miniprofiler", "http.debug.data-readable MiniProfiler"},
		{"djdt", "http.debug.data-readable Django Debug Toolbar"},
		{"chromelogger", "http.debug.log-headers ChromeLogger"},
		{"firephp", "http.debug.log-headers FirePHP"},
		{"none", ""},
	} {
		t.Run(c.tool, func(t *testing.T) {
			t.Parallel()
			rep := scan(t, debugSite(c.tool), false, DebugTools{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID+" "+f.Evidence.Data["tool"])
			}
			sort.Strings(got)
			if strings.Join(got, "|") != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestDebugLogDecoding(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 500)
	v := base64.StdEncoding.EncodeToString([]byte(`{"version":"1","rows":[["` + long + `"],["b"]]}`))
	n, excerpt, ok := chromeLogger(v)
	if !ok || n != 2 || len(excerpt) > maxExcerpt+3 {
		t.Errorf("chromeLogger: %d %d %v", n, len(excerpt), ok)
	}
	if _, _, ok := chromeLogger("not base64!"); ok {
		t.Error("garbage decoded")
	}
	if _, _, ok := chromeLogger(base64.StdEncoding.EncodeToString([]byte(`{"hello":1}`))); ok {
		t.Error("JSON without rows taken for a log")
	}
}
