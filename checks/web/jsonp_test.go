package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestJSONP(t *testing.T) {
	identifier := regexp.MustCompile(`^[A-Za-z_$][\w.$]*$`)
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'self'")
		// DVWA's CSP page (high): its script builds the URL, relative to the page.
		fmt.Fprint(w, `<html><script src="/static/app.js"></script><a href="/api/plain">plain</a></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var s = document.createElement("script"); s.src = "api/sum.php?callback=solveSum";
fetch("/api/weather?cb=show"); fetch("/api/strict?jsonp=x");`)
	})
	// Writes the callback back as sent.
	mux.HandleFunc("/api/sum.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, r.URL.Query().Get("callback")+`({"answer":"15"})`) //nolint:gosec // a deliberately vulnerable test endpoint
	})
	// A function name only.
	mux.HandleFunc("/api/weather", func(w http.ResponseWriter, r *http.Request) {
		cb := r.URL.Query().Get("cb")
		if !identifier.MatchString(cb) {
			cb = "callback"
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "/**/ typeof "+cb+" === 'function' && "+cb+`({"temp":20});`) //nolint:gosec // a deliberately vulnerable test endpoint
	})
	// JSON with nosniff: browsers won't run it.
	mux.HandleFunc("/api/strict", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprint(w, r.URL.Query().Get("jsonp")+`({"a":1})`) //nolint:gosec // a deliberately vulnerable test endpoint
	})
	// JSON, whatever callback says.
	mux.HandleFunc("/api/plain", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"a":1}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, JSLibraries{}, JSONP{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "http.jsonp") {
			got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.RuleID + " csp=" + fmt.Sprint(f.Evidence.Data["csp"] != "")
		}
	}
	want := map[string]string{"/api/sum.php": "http.jsonp.arbitrary csp=true", "/api/weather": "http.jsonp.callback csp=true"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("findings: %v, want %v", got, want)
	}
}
