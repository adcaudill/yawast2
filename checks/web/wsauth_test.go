package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

const goodToken = "good-token-1234567890"

// tokenWS is a socket at /stream that wants {"type":"auth","token":...}
// first: mode "checked" greets only goodToken, "any" any token, and
// "none" everyone, with the account's email (and, with leak, its password
// hash). Others are closed with 4401.
func tokenWS(mode string, leak bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" {
			fmt.Fprint(w, "<html><body>app</body></html>")
			return
		}
		c := httpxtest.WSUpgrade(w, r, "")
		if c == nil {
			return
		}
		defer c.Close()
		first, err := c.Read()
		if err != nil {
			return
		}
		var m struct{ Token string }
		_ = json.Unmarshal([]byte(first), &m)
		ok := mode == "none" || mode == "any" && m.Token != "" || m.Token == goodToken
		if !ok {
			c.CloseWith(4401, "unauthorized")
			return
		}
		hello := `{"type":"hello","user":{"email":"alice@example.com","name":"Alice"}}`
		if leak {
			hello = `{"type":"hello","user":{"email":"alice@example.com","password_hash":"$2b$12$abcdefghijklmnopqrstuv"}}`
		}
		_ = c.Send(hello)
		_, _ = c.Read()
	})
}

// openedSocket stands in for the browser: the page opened /stream with
// the token in its first message (and, with inURL, in its URL too).
type openedSocket struct {
	base  string
	inURL bool
}

func (openedSocket) Meta() engine.Meta {
	return engine.Meta{ID: "test.opened-socket", Name: "opened socket", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (o openedSocket) Run(_ context.Context, env *engine.Env) error {
	u := "ws" + strings.TrimPrefix(o.base, "http") + "/stream"
	if o.inURL {
		u += "?access_token=" + goodToken
	}
	engine.Append(env.KB, facts.APIRequests, browser.Request{Method: browser.MethodWebSocket, URL: u, Status: 101, Page: o.base + "/",
		Headers: map[string]string{}, Frames: []browser.Frame{{Sent: true, Data: `{"type":"auth","token":"` + goodToken + `"}`},
			{Data: `{"type":"hello","user":{"email":"alice@example.com"}}`}}})
	return nil
}

func TestWSCredentials(t *testing.T) { //nolint:paralleltest // overrides wsQuiet
	old, oldPages := wsQuiet, maxWSPages
	wsQuiet, maxWSPages = 250*time.Millisecond, 0
	t.Cleanup(func() { wsQuiet, maxWSPages = old, oldPages })
	for _, c := range []struct {
		name        string
		mode        string
		leak, inURL bool
		want        []string
	}{
		{"checked", "checked", false, false, nil},
		{"any token", "any", false, false, []string{ruleWSFakeCredential}},
		{"no token needed", "none", false, false, []string{ruleWSUnauthenticate}},
		{"the token in the URL too", "checked", false, true, []string{ruleWSTokenInURL}},
		{"a password hash sent", "checked", true, false, []string{ruleWSSecretField}},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(tokenWS(c.mode, c.leak))
			t.Cleanup(srv.Close)
			acct := &authcfg.Account{Name: "alice", Email: "alice@example.com"}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Auth: authcfg.Accounts(acct)},
				recon.Root{}, openedSocket{base: srv.URL, inURL: c.inURL}, WebSocket{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleWSOriginNotChk || f.RuleID == ruleCSWSH {
					continue // the fake checks no origin: http.websocket's own test covers it
				}
				got = append(got, f.RuleID)
			}
			for _, f := range rep.Findings { // every finding's, the hijacking test's too
				if strings.Contains(f.Location.URL, goodToken) {
					t.Errorf("the token in a finding's location: %s", f.Location.URL)
				}
			}
			sort.Strings(got)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestWSCredParam(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		"ws://x/socket.io/?EIO=4&transport=websocket&sid=AbCdEfGhIjKlMnOp": false, // Engine.IO's connection ID
		"ws://x/live?sid=AbCdEfGhIjKlMnOp":                                 true,
		"ws://x/hubs/chat?id=abc&access_token=eyJhbGciOi":                  true,
	} {
		u, _ := url.Parse(raw)
		got := false
		for name := range u.Query() {
			got = got || wsCredParamIn(u, name)
		}
		if got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
}
