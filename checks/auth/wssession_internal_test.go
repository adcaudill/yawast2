package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

// sessionSocket greets the session in the sid cookie at /live. With
// store, it looks the session up (ended sessions are guests); without,
// any sid of the right form is taken (a signed cookie, checked for its
// signature alone). end ends the session.
func sessionSocket(store bool) (*httptest.Server, func()) {
	var mu sync.Mutex
	live := map[string]bool{"s3ss10n-alice": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := httpxtest.WSUpgrade(w, r, "")
		if c == nil {
			return
		}
		defer c.Close()
		sid := ""
		if ck, err := r.Cookie("sid"); err == nil {
			sid = ck.Value
		}
		mu.Lock()
		ok := strings.HasPrefix(sid, "s3ss10n-") && (!store || live[sid])
		mu.Unlock()
		if ok {
			_ = c.Send(`{"type":"hello","user":"alice","unread":3}`)
		} else {
			_ = c.Send(`{"type":"hello","user":null}`)
		}
		_, _ = c.Read()
	}))
	return srv, func() { mu.Lock(); live = map[string]bool{}; mu.Unlock() }
}

// signOutSockets runs the sign-out's socket test with the session ended
// in between.
type signOutSockets struct {
	u   *url.URL
	end func()
}

func (signOutSockets) Meta() engine.Meta {
	return engine.Meta{ID: "test.signout-sockets", Name: "sign-out sockets", Description: "test fixture", Phase: engine.PhaseFinal,
		Rules: []string{ruleWSAfterSignOut}}
}

func (s signOutSockets) Run(ctx context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.WebSockets, facts.WebSocketEndpoint{URL: s.u, Kind: "websocket"})
	in := &signedIn{session: &httpx.Session{Cookie: "sid=s3ss10n-alice"}}
	socks := socketBaselines(ctx, env, in)
	s.end()
	testSocketsAfterSignOut(ctx, env, socks, in, "Sign out")
	return nil
}

func TestSocketsAfterSignOut(t *testing.T) { //nolint:paralleltest // sets wsQuiet
	old := wsQuiet
	wsQuiet = 250 * time.Millisecond
	t.Cleanup(func() { wsQuiet = old })
	for _, c := range []struct {
		name  string
		store bool
		want  int
	}{{"the socket looks the session up", true, 0}, {"the socket takes the cookie's form", false, 1}} {
		t.Run(c.name, func(t *testing.T) {
			srv, end := sessionSocket(c.store)
			t.Cleanup(srv.Close)
			u, _ := url.Parse("ws" + strings.TrimPrefix(srv.URL, "http") + "/live")
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signOutSockets{u: u, end: end})
			if got := len(enginetest.Find(rep, ruleWSAfterSignOut)); got != c.want {
				t.Errorf("findings %d, want %d", got, c.want)
			}
		})
	}
}
