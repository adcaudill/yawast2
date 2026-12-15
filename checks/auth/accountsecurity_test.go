package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// securitySite: a home page linking to its settings, with what each case
// gives: a sessions page, a two-factor page, an OAuth discovery document,
// and a page of authorized applications.
func securitySite(t *testing.T, sessions, mfa, oauthServer, grants bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Home</h1><a href="/settings">Settings</a>`)
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, _ *http.Request) {
		links := `<a href="/settings/profile">Profile</a>`
		if sessions {
			links += ` <a href="/settings/sessions-page">Security</a>`
		}
		if mfa {
			links += ` <a href="/settings/security">Sign-in options</a>`
		}
		if grants {
			links += ` <a href="/settings/apps">Apps</a>`
		}
		page(w, `<h1>Settings</h1>`+links)
	})
	mux.HandleFunc("GET /settings/profile", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Profile</h1><form method="post"><input name="name"><button>Save</button></form>`)
	})
	if sessions {
		mux.HandleFunc("GET /settings/sessions-page", func(w http.ResponseWriter, _ *http.Request) {
			page(w, `<h1>Active sessions</h1><ul><li>Firefox on Linux</li></ul><button>Log out other sessions</button>`)
		})
	}
	if mfa {
		mux.HandleFunc("GET /settings/security", func(w http.ResponseWriter, _ *http.Request) {
			page(w, `<h1>Two-factor authentication</h1><button>Set up an authenticator app</button>`)
		})
	}
	if grants {
		mux.HandleFunc("GET /settings/apps", func(w http.ResponseWriter, _ *http.Request) {
			page(w, `<h1>Authorized applications</h1><ul><li>CI bot <button>Revoke</button></li></ul>`)
		})
	}
	if oauthServer {
		mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer": %q, "authorization_endpoint": %q, "token_endpoint": %q}`, srv.URL, srv.URL+"/oauth/authorize", srv.URL+"/oauth/token")
		})
	}
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestAccountSecurity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name                            string
		signedIn                        bool
		sessions, mfa, oauthSrv, grants bool
		want                            []string
	}{
		{"everything there", true, true, true, false, false, nil},
		{"nothing there", true, false, false, false, false, []string{"auth.mfa.not-offered", "auth.session.no-session-list"}},
		{"an authorization server without grants", true, true, true, true, false, []string{"auth.oauth.no-grant-revocation"}},
		{"an authorization server with grants", true, true, true, true, true, nil},
		{"not signed in", false, false, false, true, false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := securitySite(t, c.sessions, c.mfa, c.oauthSrv, c.grants)
			seed := enginetest.Seed{}
			if c.signedIn {
				seed.Session = &facts.SessionInfo{}
			}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{}, seed, recon.Root{}, discovery.Crawl{MaxPages: 10}, auth.AccountSecurity{})
			var got []string
			for _, id := range enginetest.RuleIDs(rep) {
				if id == "auth.mfa.not-offered" || id == "auth.session.no-session-list" || id == "auth.oauth.no-grant-revocation" {
					got = append(got, id)
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("rules %v, want %v", got, c.want)
			}
		})
	}
}
