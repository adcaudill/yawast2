package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// massSeed signs the scan in (sid=me) and adds the update request a
// rendered page's script would send.
type massSeed struct{ update browser.Request }

func (massSeed) Meta() engine.Meta {
	return engine.Meta{ID: "test.mass-seed", Name: "seed", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (s massSeed) Run(_ context.Context, env *engine.Env) error {
	env.HTTP.SetSession(&httpx.Session{Cookie: "sid=me"})
	engine.Set(env.KB, facts.Session, facts.SessionInfo{Cookie: "sid=me"})
	engine.Append(env.KB, facts.APIRequests, s.update)
	return nil
}

// settingsAPI is a JSON settings record for the session sid=me; vulnerable
// assigns every field a PUT names, otherwise display_name alone.
type settingsAPI struct {
	vulnerable bool
	mu         sync.Mutex
	rec        map[string]any
	puts       []map[string]any
}

func (a *settingsAPI) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "me" || r.URL.Path != "/api/settings" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Method == http.MethodPut {
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			a.puts = append(a.puts, in)
			for k, v := range in {
				if k == "display_name" || (a.vulnerable && k != "username") {
					a.rec[k] = v
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.rec)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMassAssignment(t *testing.T) {
	t.Parallel()
	initial := func(owner string) map[string]any {
		return map[string]any{"username": owner, "display_name": "Alice", "bio": "hi", "role": "member", "is_admin": false}
	}
	for _, c := range []struct {
		name       string
		vulnerable bool
		owner      string
		level      engine.Intrusiveness
		want       []string
		noPuts     bool
	}{
		{"vulnerable, intrusive", true, "alice", engine.Intrusive, []string{"auth.mass-assignment.field bio"}, false},
		{"vulnerable, dangerous", true, "alice", engine.Dangerous,
			[]string{"auth.mass-assignment.field bio", "auth.mass-assignment.privilege is_admin"}, false},
		{"allow-listed", false, "alice", engine.Dangerous, nil, false},
		{"someone else's record", true, "bob", engine.Dangerous, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			api := &settingsAPI{vulnerable: c.vulnerable, rec: initial(c.owner)}
			srv := api.server(t)
			seed := massSeed{browser.Request{Method: http.MethodPut, URL: srv.URL + "/api/settings", ContentType: "application/json",
				Body: `{"display_name":"what the browser typed"}`, Headers: map[string]string{"X-CSRF-Token": "t0k"}}}
			settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("alice", "pw", ""))}
			run, _, err := engine.Selection{MaxIntrusiveness: c.level}.Select([]engine.Check{seed, auth.MassAssignment{}})
			if err != nil {
				t.Fatal(err)
			}
			rep := enginetest.RunWith(t, srv.URL+"/", c.level, settings, run...)
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID+" "+f.Location.Parameter)
				if f.Evidence.Data["restored"] != "yes" {
					t.Errorf("%s not restored: %v", f.RuleID, f.Evidence.Data)
				}
			}
			slices.Sort(got)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("findings %v, want %v", got, c.want)
			}
			api.mu.Lock()
			defer api.mu.Unlock()
			if !reflect.DeepEqual(api.rec, initial(c.owner)) {
				t.Errorf("record left changed: %v", api.rec)
			}
			if c.noPuts && len(api.puts) != 0 {
				t.Errorf("someone else's record was updated: %v", api.puts)
			}
			for _, p := range api.puts {
				if p["display_name"] != "Alice" {
					t.Errorf("an update changed what the user sees: %v", p)
				}
				if c.level < engine.Dangerous && (p["role"] != nil || p["is_admin"] != nil) {
					t.Errorf("a privilege field was sent below dangerous: %v", p)
				}
			}
		})
	}
}
