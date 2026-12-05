package discovery_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const spaShell = `<!doctype html><html><head><title>Widgets</title></head>
<body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div>
<script src="/static/app.js"></script></body></html>`

// spaScript renders the app: navigation (client-side routes), a search
// link with a parameter, and on /login a form that posts normally. It also
// calls a JSON API, as single-page apps do.
const spaScript = `(function () {
  var root = document.getElementById("root");
  var nav = '<nav><a href="/">Home</a> <a href="/login">Sign in</a> <a href="/search?q=widgets">Search</a></nav>';
  var page = location.pathname === "/login"
    ? '<form method="post" action="/session"><input name="username"><input type="password" name="password"><button>Sign in</button></form>'
    : '<p>Welcome to Widgets.</p>';
  root.innerHTML = nav + page;
  fetch("/api/featured", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({limit: 3})});
})();`

// newSPA serves the shell for every page path, as single-page apps do.
func newSPA() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, spaScript)
	})
	mux.HandleFunc("POST /api/featured", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[]`)
	})
	mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
		// A known user gets a different message: user enumeration.
		if r.FormValue("username") == "admin" {
			fmt.Fprint(w, "<p>Incorrect password.</p>")
			return
		}
		fmt.Fprint(w, "<p>No account with that username.</p>")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, spaShell)
	})
	return httptest.NewServer(mux)
}

func browserAvailable(rep *finding.Report) bool {
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "install Chrome") {
				return false
			}
		}
	}
	return true
}

func TestRenderSPA(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := newSPA()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2},
		discovery.Render{}, auth.UserEnum{})
	if !browserAvailable(rep) {
		t.Skip("no browser")
	}
	var shell, summary *finding.Observation
	for i, o := range enginetest.Observations(rep, "crawl.render") {
		switch {
		case o.Value == "client-rendered":
			shell = &enginetest.Observations(rep, "crawl.render")[i]
		case strings.HasPrefix(o.Value, "rendered"):
			summary = &enginetest.Observations(rep, "crawl.render")[i]
		}
	}
	if shell == nil || summary == nil || summary.Data["forms"] != "1" {
		t.Fatalf("observations: %+v", enginetest.Observations(rep, "crawl.render"))
	}
	if api := enginetest.Observations(rep, "api.requests"); len(api) != 1 || !strings.Contains(strings.Join(api[0].Items, " "), "POST "+srv.URL+"/api/featured (application/json)") {
		t.Errorf("api requests: %+v", api)
	}
	// The login form exists only once rendered; user enumeration now tests it.
	f := enginetest.Find(rep, "auth.user-enum.response")
	if len(f) != 1 || !strings.HasSuffix(f[0].Location.URL, "/session") {
		t.Errorf("user enumeration through the rendered form: %v", enginetest.RuleIDs(rep))
	}
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			t.Logf("note: %s", n)
		}
	}
}

func TestRenderWithoutBrowser(t *testing.T) {
	srv := newSPA()
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Browser: "/nonexistent/chrome"},
		recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, discovery.Render{})
	if browserAvailable(rep) {
		t.Errorf("expected a note about the missing browser: %+v", rep.Checks)
	}
	if o := enginetest.Observations(rep, "crawl.render"); len(o) != 1 || o[0].Value != "client-rendered" {
		t.Errorf("detection: %+v", o)
	}
}

func TestRenderServerRendered(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Shop</h1><a href="/a">a</a><script src="/app.js"></script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, discovery.Render{})
	if len(enginetest.Observations(rep, "crawl.render")) != 0 {
		t.Error("a server-rendered page needs no rendering")
	}
}
