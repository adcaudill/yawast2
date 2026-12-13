package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// csrfHeaderApp is a client-rendered page whose script sends four POSTs on
// load, each with X-CSRF-Token from the XSRF-TOKEN cookie (double submit).
func csrfHeaderApp() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "tok0123456789abcdef0123456789", Path: "/", SameSite: http.SameSiteLaxMode}) //nolint:gosec // double submit: the page reads it, over plain HTTP in tests
		fmt.Fprint(w, `<!doctype html><html><head><script src="/app.js" defer></script></head><body><div id="root"></div>`+
			`<noscript>Enable JavaScript.</noscript></body></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, `var t = document.cookie.replace(/.*XSRF-TOKEN=([^;]*).*/, "$1");
["/api/ignore", "/api/presence", "/api/origin", "/api/checked"].forEach(function (p) {
  fetch(p, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": t}, body: JSON.stringify({seen: true})});
});
document.getElementById("root").textContent = "Notifications";`)
	})
	ok := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}
	deny := func(w http.ResponseWriter) { http.Error(w, `{"error":"invalid CSRF token"}`, http.StatusForbidden) }
	mux.HandleFunc("POST /api/ignore", func(w http.ResponseWriter, _ *http.Request) { ok(w) })
	mux.HandleFunc("POST /api/presence", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") == "" {
			deny(w)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /api/origin", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && !strings.HasPrefix(o, "http://127.0.0.1") {
			deny(w)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /api/checked", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("XSRF-TOKEN")
		if err != nil || r.Header.Get("X-CSRF-Token") != c.Value {
			deny(w)
			return
		}
		ok(w)
	})
	return mux
}

func TestCSRFHeader(t *testing.T) {
	t.Parallel()
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("needs Chrome or Chromium")
	}
	srv := httptest.NewServer(csrfHeaderApp())
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Render: "always"},
		recon.Root{}, discovery.Crawl{MaxPages: 5}, discovery.Render{}, CSRFValidation{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.RuleID
	}
	want := map[string]string{
		"/api/ignore":   ruleCSRFNotValidated,
		"/api/presence": ruleCSRFHeaderNotValidated,
		"/api/origin":   ruleCSRFHeaderNotValidated,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("findings: %v\nwant %v", got, want)
	}
}
