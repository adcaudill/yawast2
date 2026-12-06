package csti

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// standIn interpolates {{<integer>*<integer>}} inside ng-app, skipping
// ng-non-bindable, as AngularJS would (for tests: nothing else runs).
const standIn = `window.angular={version:{full:"1.8.3-test"}};document.addEventListener("DOMContentLoaded",function(){
function w(n){if(n.nodeType===1&&n.hasAttribute("ng-non-bindable"))return;if(n.nodeType===3){n.nodeValue=n.nodeValue.replace(/\{\{(\d+)\*(\d+)\}\}/g,function(_,a,b){return String(a*b)});return}
for(var c=n.firstChild;c;c=c.nextSibling)w(c)}document.querySelectorAll("[ng-app]").forEach(w)});`

func site() http.Handler {
	mux := http.NewServeMux()
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, body, html.EscapeString(r.URL.Query().Get("name")))
		}
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/app?name=a">app</a> <a href="/bound?name=a">bound</a> <a href="/plain?name=a">plain</a>`)
	})
	mux.HandleFunc("/angular.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, standIn)
	})
	mux.Handle("/app", page(`<script src="/angular.js"></script><div ng-app><p>Hi %s</p></div>`))
	mux.Handle("/bound", page(`<script src="/angular.js"></script><div ng-app><p ng-non-bindable>Hi %s</p></div>`))
	mux.Handle("/plain", page(`<p>Hi %s</p>`)) // raw braces, but no framework
	return mux
}

func scan(t *testing.T, settings engine.Settings) *finding.Report {
	srv := httptest.NewServer(site())
	t.Cleanup(srv.Close)
	return enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, discovery.Crawl{MaxPages: 10}, Check{})
}

func TestCSTI(t *testing.T) {
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("needs Chrome or Chromium")
	}
	rep := scan(t, engine.Settings{Browsers: pool})
	if len(rep.Findings) != 1 {
		t.Fatalf("findings: %v", enginetest.RuleIDs(rep))
	}
	f := rep.Findings[0]
	if !strings.HasSuffix(strings.Split(f.Location.URL, "?")[0], "/app") || f.Location.Parameter != "name" ||
		f.Evidence.Data["framework"] != "AngularJS 1.8.3-test" || f.Confidence != finding.ConfidenceCertain {
		t.Errorf("finding: %+v", f)
	}
}

func TestCSTIWithoutBrowser(t *testing.T) {
	pool := browser.NewPool(browser.Config{Exec: "/nonexistent/chrome"})
	t.Cleanup(pool.Close)
	rep := scan(t, engine.Settings{Browsers: pool})
	if len(rep.Findings) != 0 {
		t.Errorf("reported without a browser: %v", enginetest.RuleIDs(rep))
	}
	var notes []string
	for _, c := range rep.Checks {
		if c.ID == "inject.csti" {
			notes = c.Notes
		}
	}
	// /app and /bound reflect raw on AngularJS pages; /plain has no framework.
	if len(notes) != 1 || !strings.Contains(notes[0], "/app (name)") || !strings.Contains(notes[0], "/bound (name)") ||
		strings.Contains(notes[0], "/plain") {
		t.Errorf("notes: %v", notes)
	}
}
