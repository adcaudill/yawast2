package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// endsSessions ends every session of the site while the idle one rests, as
// an attack check that signs out everywhere may.
type endsSessions struct{ do func() bool } // whether it did, or is to be asked again

func (endsSessions) Meta() engine.Meta {
	return engine.Meta{ID: "test.ends-sessions", Name: "test", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c endsSessions) Run(ctx context.Context, _ *engine.Env) error {
	for !c.do() {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

func TestIdleTimeout(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		timeout  time.Duration // the site's; 0: none
		attacked bool          // another check ends every session,
		after    int           // once so many were made (the scan's is the first),
		quiet    time.Duration // and none was used for so long
		want     bool
	}{
		{"never ends", 0, false, 0, 0, true},
		{"never ends, but another check ended it", 0, true, 2, 2 * time.Second, true},
		{"never ends, but another check ended it at once", 0, true, 2, 0, true},
		{"ends", 3 * time.Second, false, 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			sessions, n, last := map[string]time.Time{}, 0, time.Now()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				mu.Lock()
				defer mu.Unlock()
				last = time.Now()
				if r.URL.Path == "/login" && r.Method == http.MethodPost && r.FormValue("username") == "ann" && r.FormValue("password") == "Ann-pass-12345" {
					n++
					id := fmt.Sprintf("session-%032d", n)
					sessions[id] = time.Now()
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
					http.Redirect(w, r, "/account", http.StatusFound)
					return
				}
				in := false
				if c, err := r.Cookie("sid"); err == nil {
					used, ok := sessions[c.Value]
					if in = ok && (tt.timeout == 0 || time.Since(used) < tt.timeout); in {
						sessions[c.Value] = time.Now()
					}
				}
				switch {
				case in:
					_, _ = fmt.Fprint(w, `<h1>Ann's account</h1><p>Your orders, your address, and your cards.</p><a href="/logout">Sign out</a>`)
				case r.URL.Path == "/account":
					http.Redirect(w, r, "/login", http.StatusFound)
				default:
					_, _ = fmt.Fprint(w, `<h1>Sign in</h1><form method="post" action="/login"><input name="username"><input type="password" name="password"><button>Sign in</button></form>`)
				}
			}))
			t.Cleanup(srv.Close)
			accounts := &authcfg.Config{Accounts: []*authcfg.Account{{Name: "ann", Form: &authcfg.Form{User: "ann",
				Password: authcfg.NewSecret("Ann-pass-12345"), URL: srv.URL + "/login"}}}}
			checks := []engine.Check{recon.Root{}, auth.Login{}, auth.IdleTimeout{}}
			if tt.attacked {
				checks = append(checks, endsSessions{do: func() bool {
					mu.Lock()
					defer mu.Unlock()
					if n < tt.after || time.Since(last) < tt.quiet {
						return false
					}
					clear(sessions)
					return true
				}})
			}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, IdleTimeout: 4 * time.Second}, checks...)
			if got := len(enginetest.Find(rep, "auth.session.idle-timeout")) == 1; got != tt.want {
				t.Errorf("reported %v, want %v\nnotes: %s", got, tt.want, notes(rep))
			}
			if ended := strings.Contains(notes(rep), "the session ended after"); ended == tt.want {
				t.Errorf("notes: %s", notes(rep))
			}
		})
	}
}
