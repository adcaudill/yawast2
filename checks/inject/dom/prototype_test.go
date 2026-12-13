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
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// naiveParser writes nested keys (a[b], a.b) from s into an object.
const naiveParser = `function parse(s) { var out = {};
  s.split("&").forEach(function (pair) { var kv = pair.split("="); if (!kv[0]) return;
    var parts = decodeURIComponent(kv[0]).replace(/\]/g, "").split(/\[|\./), o = out;
    for (var i = 0; i < parts.length - 1; i++) { if (!o[parts[i]]) o[parts[i]] = {}; o = o[parts[i]]; }
    o[parts[parts.length - 1]] = decodeURIComponent(kv[1] || ""); });
  return out; }`

func TestPrototypePollution(t *testing.T) {
	t.Parallel()
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("needs Chrome or Chromium")
	}
	pages := map[string]string{
		"/query":    naiveParser + `parse(location.search.slice(1));`,
		"/fragment": naiveParser + `parse(location.hash.slice(1));`,
		"/safe":     `Object.fromEntries(new URLSearchParams(location.search));`,
	}
	mux := http.NewServeMux()
	var links []string
	for p, script := range pages {
		links = append(links, `<a href="`+p+`?a=1">x</a>`)
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `<html><body><script>%s</script></body></html>`, script)
		})
	}
	sort.Strings(links)
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Join(links, " ")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Browsers: pool},
		recon.Root{}, discovery.Crawl{MaxPages: 10}, dom.Prototype{})
	var got []string
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got = append(got, path+" "+f.Location.ParameterIn+" "+f.Location.Parameter)
	}
	sort.Strings(got)
	want := []string{
		"/fragment fragment __proto__.x", "/fragment fragment __proto__[x]",
		"/fragment fragment constructor.prototype.x", "/fragment fragment constructor[prototype][x]",
		"/query query __proto__.x", "/query query __proto__[x]",
		"/query query constructor.prototype.x", "/query query constructor[prototype][x]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
