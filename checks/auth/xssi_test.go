package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// scriptSeed signs the scan in (sid=me) and fetches the site's scripts
// with the session, as the signed-in crawl does.
type scriptSeed struct{ paths []string }

func (scriptSeed) Meta() engine.Meta {
	return engine.Meta{ID: "test.script-seed", Name: "seed", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (s scriptSeed) Run(ctx context.Context, env *engine.Env) error {
	env.HTTP.SetSession(&httpx.Session{Cookie: "sid=me"})
	engine.Set(env.KB, facts.Session, facts.SessionInfo{Cookie: "sid=me"})
	for _, p := range s.paths {
		u, _ := env.Target.Parse(p)
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			return err
		}
		engine.Append(env.KB, facts.Scripts, ex)
	}
	return nil
}

func TestXSSI(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		signedIn := err == nil && c.Value == "me"
		switch r.URL.Path {
		case "/user.js": // the user's data, as a script
			w.Header().Set("Content-Type", "text/javascript")
			if signedIn {
				fmt.Fprint(w, `window.currentUser = {"email": "Alice@example.com", "plan": "pro"};`)
			} else {
				fmt.Fprint(w, `window.currentUser = null;`)
			}
		case "/public.js": // the same for everyone
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `var support = "alice@example.com";`)
		case "/user.json": // JSON: browsers don't run it from <script>
			w.Header().Set("Content-Type", "application/json")
			if signedIn {
				fmt.Fprint(w, `{"email": "alice@example.com"}`)
			}
		}
	}))
	defer srv.Close()
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("alice@example.com", "pw", ""))}
	rep := enginetest.RunWith(t, srv.URL, engine.Safe, settings, scriptSeed{[]string{"/user.js", "/public.js", "/user.json"}}, auth.XSSI{})
	fs := enginetest.Find(rep, "auth.xssi")
	if len(fs) != 1 || fs[0].Location.URL != srv.URL+"/user.js" {
		t.Fatalf("%+v", fs)
	}
}
