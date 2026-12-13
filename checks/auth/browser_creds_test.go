package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// spaApp is a single-page app: its shell draws its links from /api/menu,
// and the page they lead to has an injectable parameter. allowed decides
// which requests hold the credentials; scope says what needs them: "api"
// (only the API, as a bearer token protects it) or "all" (every request, as
// HTTP authentication protects a site). The shell also loads a script from
// cdn, which must never receive the credentials.
func spaApp(t *testing.T, scope string, allowed func(*http.Request) bool, challenge string, cdn string) *httptest.Server {
	t.Helper()
	refuse := func(w http.ResponseWriter) {
		if challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		http.Error(w, "sign in", http.StatusUnauthorized)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		needs := scope == "all" || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/account/")
		if needs && !allowed(r) {
			refuse(w)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><head><script src="%s/lib.js"></script></head><body><div id="app"></div><script>
fetch('/api/menu').then(r => r.json()).then(d => {
  document.getElementById('app').innerHTML = d.links.map(l => '<a href="' + l + '">' + l + '</a>').join(' ');
});</script></body></html>`, cdn)
		case "/api/menu":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"links": ["/account/orders?id=7"]}`)
		case "/account/orders":
			w.Header().Set("Content-Type", "text/html")
			if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
				fmt.Fprint(w, "<p>"+sqlError+"</p>")
				return
			}
			fmt.Fprint(w, "<p>Order details</p>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// cdnServer serves a script, recording whether a request to it carried
// credentials.
func cdnServer(t *testing.T) (string, *atomic.Bool, *atomic.Int64) {
	t.Helper()
	var leaked atomic.Bool
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" {
			leaked.Store(true)
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "window.lib = 1;")
	}))
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), &leaked, &hits
}

func scanSPA(t *testing.T, acct *authcfg.Account) *engine.Settings {
	t.Helper()
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	return &engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)}
}

// The browser renders a single-page app with the account's credentials:
// its API calls carry them, so its links are drawn and the page behind
// them tested; a script from another host gets nothing.
func TestBrowserCredentials(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name      string
		scope     string
		challenge string
		allowed   func(*http.Request) bool
		acct      *authcfg.Account
	}{
		{"bearer", "api", "", func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer spa-token-1" },
			&authcfg.Account{Name: "api", Bearer: ptr(authcfg.NewSecret("spa-token-1"))}},
		{"header", "api", "", func(r *http.Request) bool { return r.Header.Get("X-Api-Key") == "spa-key-1" },
			&authcfg.Account{Name: "key", Headers: map[string]authcfg.Secret{"X-Api-Key": authcfg.NewSecret("spa-key-1")}}},
		{"basic", "all", `Basic realm="lab"`, func(r *http.Request) bool {
			u, p, ok := r.BasicAuth()
			return ok && u == "ops" && p == "spa-pass-1"
		}, &authcfg.Account{Name: "ops", Basic: &authcfg.Basic{User: "ops", Password: authcfg.NewSecret("spa-pass-1")}}},
		{"cookie", "api", "", func(r *http.Request) bool {
			c, err := r.Cookie("sid")
			return err == nil && c.Value == "spa-session-1"
		}, &authcfg.Account{Name: "sess", Cookie: ptr(authcfg.NewSecret("sid=spa-session-1"))}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cdn, leaked, hits := cdnServer(t)
			srv := spaApp(t, tt.scope, tt.allowed, tt.challenge, cdn)
			settings := scanSPA(t, tt.acct)
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, *settings,
				recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, discovery.Render{}, sqli.Check{})
			if len(enginetest.Observations(rep, "auth.session")) != 1 {
				t.Fatalf("not signed in: %s", notes(rep))
			}
			if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/account/orders") {
				t.Fatalf("the app's links weren't drawn: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
			}
			if hits.Load() == 0 {
				t.Fatal("the browser didn't load the CDN's script")
			}
			if leaked.Load() {
				t.Fatal("the credentials went to another host")
			}
		})
	}
}

// HTTP Digest in the browser: Chrome answers the challenge with the
// account's credentials, so a site wholly behind it renders.
func TestBrowserCredentialsDigest(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	cdn, _, _ := cdnServer(t)
	srv := spaApp(t, "all", func(r *http.Request) bool {
		a := r.Header.Get("Authorization")
		return strings.HasPrefix(a, "Digest ") && strings.Contains(a, `username="ops"`)
	}, `Digest realm="lab", qop="auth", nonce="abc123", algorithm=MD5`, cdn)
	settings := scanSPA(t, &authcfg.Account{Name: "ops", Digest: &authcfg.Basic{User: "ops", Password: authcfg.NewSecret("digest-pass-1")}})
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, *settings,
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, discovery.Render{}, sqli.Check{})
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 {
		t.Fatalf("the app's links weren't drawn: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
}

// --header goes with the browser's requests on the target's site, and no
// further: before, it went to every host a page loaded from.
func TestBrowserGlobalHeader(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	cdn, leaked, hits := cdnServer(t)
	srv := spaApp(t, "api", func(r *http.Request) bool { return r.Header.Get("X-Api-Key") == "global-key-1" }, "", cdn)
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	opts := httpx.DefaultOptions()
	opts.Headers = http.Header{"X-Api-Key": {"global-key-1"}}
	opts.HealthURL = srv.URL + "/"
	rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, engine.Settings{Browsers: pool}, opts,
		recon.Root{}, discovery.Crawl{MaxPages: 20}, discovery.Render{}, sqli.Check{})
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 {
		t.Fatalf("the app's links weren't drawn: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if hits.Load() == 0 || leaked.Load() {
		t.Fatalf("CDN requests %d, got the header: %v", hits.Load(), leaked.Load())
	}
}
