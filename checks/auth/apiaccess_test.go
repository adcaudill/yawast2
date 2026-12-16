package auth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

const apiSpecOverClaims = `{"openapi": "3.0.3", "info": {"title": "Shop", "version": "2"}, "servers": [{"url": "/api"}],
 "security": [{"bearer": []}], "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
 "paths": {
  "/status": {"get": {"operationId": "getStatus", "responses": {"200": {"description": "ok"}}}},
  "/orders": {"get": {"operationId": "listOrders", "responses": {"200": {"description": "ok"}}}},
  "/profile": {"get": {"operationId": "getProfile", "responses": {"200": {"description": "ok"}}}},
  "/account": {"get": {"operationId": "getAccount", "responses": {"200": {"description": "ok"}}}}}}`

const apiSpec = `{"openapi": "3.0.3", "info": {"title": "Shop", "version": "2"}, "servers": [{"url": "/api"}],
 "security": [{"bearer": []}],
 "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"},
   "key": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}},
 "paths": {
  "/status": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
  "/orders": {"get": {"operationId": "listOrders", "responses": {"200": {"description": "ok"}}}},
  "/profile": {"get": {"operationId": "getProfile", "responses": {"200": {"description": "ok"}}}},
  "/reports": {"get": {"operationId": "getReports", "security": [{"key": []}], "responses": {"200": {"description": "ok"}}}}}}`

// apiApp is an API needing a bearer token (good-token) for all but
// /api/status, and an API key (good-key) for /api/reports. Flaws: open
// (/api/orders checks nothing), anyToken (/api/profile takes any token),
// anyKey (/api/reports takes any key). /api/catalog is public, and
// /api/account private (it names the account), for the app's own requests.
func apiApp(t *testing.T, open, anyToken, anyKey, accountOpen bool) *httptest.Server {
	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	bearer := func(r *http.Request, any bool) bool {
		h := r.Header.Get("Authorization")
		return strings.HasPrefix(h, "Bearer ") && (any || h == "Bearer good-token")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html><body>Shop</body></html>") })
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) { write(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /api/orders", func(w http.ResponseWriter, r *http.Request) {
		if !open && !bearer(r, false) {
			write(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		write(w, 200, []map[string]any{{"id": 1, "total": 42.5}})
	})
	mux.HandleFunc("GET /api/profile", func(w http.ResponseWriter, r *http.Request) {
		if !bearer(r, anyToken) {
			write(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		write(w, 200, map[string]any{"id": 1, "name": "Alice"})
	})
	mux.HandleFunc("GET /api/reports", func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("X-API-Key")
		if k == "" || !anyKey && k != "good-key" {
			write(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		write(w, 200, []map[string]any{{"month": "2026-11", "revenue": 1234.5}})
	})
	mux.HandleFunc("GET /api/catalog", func(w http.ResponseWriter, _ *http.Request) {
		write(w, 200, []map[string]any{{"sku": "book", "price": 9.5}})
	})
	mux.HandleFunc("GET /api/account", func(w http.ResponseWriter, r *http.Request) {
		if !accountOpen && !bearer(r, false) {
			write(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		write(w, 200, map[string]any{"email": "alice@example.com", "plan": "pro"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// scripted stands in for the requests the app's scripts made with its
// token (discovery.render records them).
type scripted struct{ base string }

func (scripted) Meta() engine.Meta {
	return engine.Meta{ID: "test.scripted", Name: "scripted", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (s scripted) Run(_ context.Context, env *engine.Env) error {
	for _, p := range []string{"/api/catalog", "/api/account"} {
		engine.Append(env.KB, facts.APIRequests, browser.Request{Method: "GET", URL: s.base + p, Status: 200, Page: s.base + "/",
			Headers: map[string]string{"Authorization": "Bearer good-token", "Accept": "application/json"}})
	}
	return nil
}

func TestAPIAccess(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                                string
		open, anyToken, anyKey, accountOpen bool
		spec                                string
		want                                []string // rule@path
	}{
		{"sound", false, false, false, false, apiSpec, nil},
		{"every flaw", true, true, true, true, apiSpec, []string{
			"auth.api.fake-credential@/api/profile", "auth.api.fake-credential@/api/reports",
			"auth.api.unauthenticated@/api/account", "auth.api.unauthenticated@/api/orders"}},
		// The description puts a requirement on /status too: public by its
		// name, it's the description that's wrong.
		{"a description that over-claims", false, false, false, false, apiSpecOverClaims, []string{
			"http.api.spec-security-mismatch@/api/status"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := apiApp(t, c.open, c.anyToken, c.anyKey, c.accountOpen)
			acct := &authcfg.Account{Name: "api", Email: "alice@example.com", Bearer: ptr(authcfg.NewSecret("good-token"))}
			settings := engine.Settings{Auth: authcfg.Accounts(acct), APIDocs: []engine.APIDoc{{Source: "spec.json", Body: []byte(c.spec)}}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings,
				recon.Root{}, auth.Login{}, scripted{base: srv.URL}, discovery.OpenAPI{}, auth.APIAccess{})
			var got []string
			for _, f := range rep.Findings {
				if strings.HasPrefix(f.RuleID, "auth.api.") || f.RuleID == "http.api.spec-security-mismatch" {
					got = append(got, f.RuleID+"@"+strings.TrimPrefix(f.Location.URL, srv.URL))
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("got %v\nwant %v\nnotes: %s", got, c.want, notes(rep))
			}
		})
	}
}
