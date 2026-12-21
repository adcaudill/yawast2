package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// oracleRun reports the page findOracle judges on.
type oracleRun struct{ in *signedIn }

func (oracleRun) Meta() engine.Meta {
	return engine.Meta{ID: "test.oracle", Name: "oracle", Description: "test fixture", Phase: engine.PhaseRecon}
}

func (r oracleRun) Run(ctx context.Context, env *engine.Env) error {
	if o := findOracle(ctx, env, r.in); o != nil {
		env.Note("judged on " + o.url)
	} else {
		env.Note("no oracle")
	}
	return nil
}

// TestOracleLandingStep: signing in lands on a step that sends a signed-in
// account on (OpenProject's /two_factor_authentication/request): the page
// it leads to is judged, not the redirect.
func TestOracleLandingStep(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in := cookieValue(r, "sid") == "A"
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "<html><body>Welcome to the site</body></html>")
		case "/step":
			if in {
				http.Redirect(w, r, "/home", http.StatusFound)
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/home":
			if !in {
				http.Redirect(w, r, "/login?back_url=/home", http.StatusFound)
				return
			}
			fmt.Fprint(w, "<html><body>Signed in as alice <a href='/logout'>Sign out</a></body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	page, _ := url.Parse(srv.URL + "/login")
	in := &signedIn{session: &httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}, page: page, landing: srv.URL + "/step"}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, oracleRun{in})
	var notes []string
	for _, c := range rep.Checks {
		notes = append(notes, c.Notes...)
	}
	if fmt.Sprint(notes) != "[judged on "+srv.URL+"/home]" {
		t.Errorf("notes: %v", notes)
	}
}
