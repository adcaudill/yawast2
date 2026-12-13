package auth_test

import (
	"context"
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
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// guardedApp serves a page linking to an injectable one, both only to
// requests that allowed says hold the credentials; others get a 401.
func guardedApp(t *testing.T, allowed func(*http.Request) bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="ops"`)
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/items?id=1">Items</a></body></html>`)
		case "/items":
			if strings.Contains(r.URL.Query().Get("id"), "'") {
				http.Error(w, sqlError, http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, `<html><body>item 1</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func scanAs(t *testing.T, target string, acct *authcfg.Account) *finding.Report {
	t.Helper()
	return enginetest.RunWith(t, target, engine.Safe, engine.Settings{Auth: authcfg.Accounts(acct)},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 10}, sqli.Check{})
}

// HTTP Basic: sent with every request, so what's behind it is crawled and
// tested, and the credentials are redacted from the evidence.
func TestLoginBasic(t *testing.T) {
	t.Parallel()
	srv := guardedApp(t, func(r *http.Request) bool {
		u, p, ok := r.BasicAuth()
		return ok && u == "ops" && p == "basic-pass-1"
	})
	rep := scanAs(t, srv.URL+"/", &authcfg.Account{Name: "ops", Basic: &authcfg.Basic{User: "ops", Password: authcfg.NewSecret("basic-pass-1")}})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "basic" || s[0].Data["account"] != "ops" || s[0].Data["authorization"] != "Basic" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 || !strings.Contains(f[0].Location.URL, "/items") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if a := strings.Join(f[0].Evidence.Request.Headers["Authorization"], ""); a != "[redacted]" {
		t.Errorf("Authorization in evidence: %q", a)
	}

	// Refused credentials: the scan goes on signed out, and says why.
	rep = scanAs(t, srv.URL+"/", &authcfg.Account{Name: "ops", Basic: &authcfg.Basic{User: "ops", Password: authcfg.NewSecret("wrong")}})
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "refused ops's basic credentials (401)") {
		t.Errorf("wrong password: %s", notes(rep))
	}
}

// A bearer token with a check page: when the token stops working, the scan
// is marked incomplete (a token given as it is can't be renewed).
func TestLoginBearerLost(t *testing.T) {
	t.Parallel()
	var served atomic.Int64
	srv := guardedApp(t, func(r *http.Request) bool {
		return r.Header.Get("Authorization") == "Bearer tok-abc-123" && served.Add(1) <= 4
	})
	acct := &authcfg.Account{Name: "api", Bearer: ptr(authcfg.NewSecret("tok-abc-123")), Check: authcfg.Check{URL: "/"}}
	rep := scanAs(t, srv.URL+"/", acct)
	if len(enginetest.Observations(rep, "auth.session")) != 1 {
		t.Fatalf("not signed in: %s", notes(rep))
	}
	if !strings.Contains(rep.Incomplete, "can't be renewed") {
		t.Errorf("incomplete: %q\nnotes: %s", rep.Incomplete, notes(rep))
	}
}

// An account's credentials go to the target's host and those it names,
// never elsewhere.
func TestLoginCredentialsStayOnHost(t *testing.T) {
	t.Parallel()
	var leaked atomic.Bool
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html></html>")
	}))
	defer other.Close()
	// A check that requests a page on another host (localhost, not
	// 127.0.0.1), as one following an off-site link would.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html></html>")
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Auth: authcfg.Accounts(
		&authcfg.Account{Name: "api", Bearer: ptr(authcfg.NewSecret("tok-stays-here"))})},
		recon.Root{}, auth.Login{}, fetchCheck{otherURL + "/x"})
	if len(enginetest.Observations(rep, "auth.session")) != 1 {
		t.Fatalf("not signed in: %s", notes(rep))
	}
	if hits.Load() == 0 {
		t.Fatal("nothing requested the other host")
	}
	if leaked.Load() {
		t.Fatal("the bearer token was sent to another host")
	}
}

func ptr[T any](v T) *T { return &v }

// fetchCheck requests url in the active phase.
type fetchCheck struct{ url string }

func (fetchCheck) Meta() engine.Meta {
	return engine.Meta{ID: "test.fetch", Phase: engine.PhaseActive, Intrusiveness: engine.Safe}
}

func (c fetchCheck) Run(ctx context.Context, env *engine.Env) error {
	_, err := env.HTTP.Get(ctx, c.url)
	return err
}

// Credentials sent as they are, watched by a logged-out pattern alone (no
// check page): a loss it matches marks the scan incomplete.
func TestLoginStaticLoggedOut(t *testing.T) {
	t.Parallel()
	var served atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Header.Get("X-API-Key") != "key-0123456789" || served.Add(1) > 3 {
			fmt.Fprint(w, "<html><body>Your key has expired</body></html>")
			return
		}
		fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a></body></html>`)
	}))
	defer srv.Close()
	pat, err := authcfg.NewPattern("key has expired")
	if err != nil {
		t.Fatal(err)
	}
	rep := scanAs(t, srv.URL+"/", &authcfg.Account{Name: "key", Headers: map[string]authcfg.Secret{"X-API-Key": authcfg.NewSecret("key-0123456789")},
		Check: authcfg.Check{LoggedOut: pat}})
	if !strings.Contains(rep.Incomplete, "can't be renewed") {
		t.Errorf("incomplete: %q\nnotes: %s", rep.Incomplete, notes(rep))
	}
}

// HTTP Digest: the credentials answer the server's challenge, so what's
// behind it is crawled and tested. (The response's hash is checked in
// internal/httpx; here, that the account signs in by Digest.)
func TestLoginDigest(t *testing.T) {
	t.Parallel()
	var basic atomic.Bool
	srv := guardedApp(t, func(r *http.Request) bool {
		a := r.Header.Get("Authorization")
		if strings.HasPrefix(a, "Basic ") {
			basic.Store(true)
		}
		return strings.HasPrefix(a, "Digest ") && strings.Contains(a, `username="ops"`)
	})
	digestFirst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Digest ") {
			w.Header().Set("WWW-Authenticate", `Digest realm="lab", qop="auth", nonce="abc123", algorithm=MD5`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer digestFirst.Close()
	rep := scanAs(t, digestFirst.URL+"/", &authcfg.Account{Name: "ops", Digest: &authcfg.Basic{User: "ops", Password: authcfg.NewSecret("digest-pass-1")}})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "digest" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	if len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if basic.Load() {
		t.Error("the password went as Basic")
	}
}
