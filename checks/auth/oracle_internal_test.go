package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// envCheck runs a function as a check.
type envCheck func(ctx context.Context, env *engine.Env)

func (envCheck) Meta() engine.Meta {
	return engine.Meta{ID: "test.env", Name: "test", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c envCheck) Run(ctx context.Context, env *engine.Env) error { c(ctx, env); return nil }

// The page that tells signed in from not may change while the scan runs:
// what other checks add shows in its list of recent activity.
func TestOracleChangedPage(t *testing.T) {
	t.Parallel()
	for _, public := range []bool{false, true} {
		t.Run(fmt.Sprintf("public %v", public), func(t *testing.T) {
			t.Parallel()
			var added, over atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				menu := ""
				for i := range 40 {
					menu += fmt.Sprintf("<li><a href=\"/page/%d\">Page %d</a></li>\n", i, i)
				}
				recent := "<li>Ann added Plans</li>\n"
				if added.Load() {
					recent = "<li>Bob added Budget</li>\n<li>Bob added Recipes</li>\n<li>Ann added Plans</li>\n"
				}
				c, _ := r.Cookie("sid")
				switch {
				case c != nil && c.Value == "halfway-0123456789":
					_, _ = fmt.Fprint(w, `<h1>Verify</h1><form method="post"><input name="code" autocomplete="one-time-code"></form><ul>`+menu+`</ul>`)
				case c != nil && strings.HasPrefix(c.Value, "session-") && !over.Load():
					_, _ = fmt.Fprint(w, "<h1>Home</h1><p>Signed in as Ann</p><a href=/logout>Sign out</a><ul>"+menu+recent+"</ul>")
				case public:
					_, _ = fmt.Fprint(w, "<h1>Home</h1><a href=/login>Sign in</a><ul>"+menu+recent+"</ul>")
				default:
					http.Redirect(w, r, "/login", http.StatusFound)
				}
			}))
			t.Cleanup(srv.Close)
			ran := false
			enginetest.Run(t, srv.URL+"/", engine.Safe, envCheck(func(ctx context.Context, env *engine.Env) {
				ran = true
				page, _ := url.Parse(srv.URL + "/login")
				in := &signedIn{page: page, landing: srv.URL + "/", session: &httpx.Session{Cookie: "sid=session-one-0123456789"}}
				o := findOracle(ctx, env, in)
				if o == nil {
					t.Error("no oracle")
					return
				}
				check := func(when, cookie string, want bool) {
					ex, err := o.get(ctx, env, &httpx.Session{Cookie: cookie})
					if err != nil || o.isSignedIn(ex) != want {
						t.Errorf("%s, %s: signed in %v (err %v), want %v", when, cookie, !want, err, want)
					}
				}
				for _, when := range []string{"as found", "with more on the page"} {
					added.Store(when != "as found")
					check(when, "sid=session-two-0123456789", true)
					check(when, "sid=halfway-0123456789", false)
					check(when, "sid=other-0123456789", false)
				}
				over.Store(true)
				check("sessions over", "sid=session-one-0123456789", false)
			}))
			if !ran {
				t.Error("the check didn't run")
			}
		})
	}
}
