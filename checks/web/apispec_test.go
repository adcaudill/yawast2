package web_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const specV2 = `{"openapi": "3.0.3", "info": {"title": "Shop", "version": "2"}, "servers": [{"url": "/api/v2"}],
 "security": [{"bearer": []}], "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
  "schemas": {"User": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}},
 "paths": {"/users/{id}": {"get": {"operationId": "getUser",
   "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}, "example": 1}],
   "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}}}}`

// specApp serves /api/v2/users/1 with a token (good-token). extra adds
// fields the schema doesn't list; v1 still serves /api/v1/users/1, without
// a token; anyVersion answers every version alike (a catch-all router).
func specApp(t *testing.T, extra, v1, anyVersion bool) *httptest.Server {
	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]any{"id": 1, "name": "Alice"}
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>Shop</body></html>"))
		case r.URL.Path == "/api/v2/users/1":
			if r.Header.Get("Authorization") != "Bearer good-token" {
				write(w, 401, map[string]string{"error": "unauthorized"})
				return
			}
			if extra {
				user["is_admin"], user["internal_note"], user["nickname"] = false, "VIP", "al"
			}
			write(w, 200, user)
		case r.URL.Path == "/api/v1/users/1" && v1, anyVersion && strings.HasSuffix(r.URL.Path, "/users/1"):
			write(w, 200, user)
		default:
			write(w, 404, map[string]string{"error": "not found"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAPISpec(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                  string
		extra, v1, anyVersion bool
		want                  []string
	}{
		{"sound", false, false, false, nil},
		{"undocumented fields, v1 open", true, true, false, []string{"http.api.old-version", "http.api.old-version-unauthenticated",
			"http.api.undocumented-field"}},
		{"a catch-all router", false, false, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := specApp(t, c.extra, c.v1, c.anyVersion)
			acct := &authcfg.Account{Name: "api", Bearer: func() *authcfg.Secret { s := authcfg.NewSecret("good-token"); return &s }()}
			settings := engine.Settings{Auth: authcfg.Accounts(acct), APIDocs: []engine.APIDoc{{Source: "spec.json", Body: []byte(specV2)}}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, auth.Login{}, discovery.OpenAPI{}, web.APISpec{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
				if f.RuleID == "http.api.undocumented-field" && f.Evidence.Data["fields"] != "internal_note, is_admin" {
					t.Errorf("fields %q (nickname isn't sensitive)", f.Evidence.Data["fields"])
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
