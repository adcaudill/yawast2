package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

// fakeWS is a site whose page opens a WebSocket at /live. check decides
// the origins it accepts: "none" (any), "exact", "prefix" (startsWith the
// site's scheme and host name), or "after" (it switches protocols, then
// closes with 1008 for a foreign origin, as applications that check in
// their connection handler do). With auth, the socket greets the visitor
// by the sid cookie, and anyone else as a guest; without, it sends the
// same ticker to everyone. sameSite is the sid cookie's attribute.
type fakeWS struct {
	check, sameSite string
	auth            bool
}

func (f fakeWS) handler() http.Handler {
	var site string
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site = "http://" + r.Host
		switch r.URL.Path {
		case "/":
			c := "sid=s3ss10n-abcdef123456; Path=/; HttpOnly"
			if f.sameSite != "" {
				c += "; SameSite=" + f.sameSite
			}
			w.Header().Add("Set-Cookie", c)
			w.Header().Add("Set-Cookie", "theme=dark; Path=/")
			fmt.Fprint(w, `<html><body><div id="chat"></div><script>
const proto = location.protocol === "https:" ? "wss://" : "ws://";
const sock = new WebSocket(proto + location.host + "/live");
</script></body></html>`)
		case "/live":
			origin := r.Header.Get("Origin")
			foreign := origin != site
			switch f.check {
			case "exact":
				if foreign {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			case "prefix":
				if !strings.HasPrefix(origin, "http://"+strings.Split(r.Host, ":")[0]) {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
			c := httpxtest.WSUpgrade(w, r, "")
			if c == nil {
				return
			}
			if f.check == "after" && foreign {
				c.CloseWith(1008, "origin not allowed")
				return
			}
			defer c.Close()
			switch {
			case !f.auth:
				_ = c.Send(fmt.Sprintf(`{"ticker":"XNN","price":%d}`, time.Now().UnixNano()%1000))
			case cookieValue(r, "sid") != "":
				_ = c.Send(`{"type":"hello","user":"alice","unread":3}`)
			default:
				_ = c.Send(`{"type":"hello","user":null}`)
			}
			_, _ = c.Read()
		default:
			http.NotFound(w, r)
		}
	})
}

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func TestWebSocket(t *testing.T) {
	old, oldPages := wsQuiet, maxWSPages
	wsQuiet, maxWSPages = 250*time.Millisecond, 0 // the browser's part is the integration test's
	t.Cleanup(func() { wsQuiet, maxWSPages = old, oldPages })
	tests := []struct {
		name string
		site fakeWS
		want string
	}{
		{"no origin check, a cookie session", fakeWS{check: "none", auth: true}, "[http.websocket.cswsh any origin cookies=sid (no SameSite: Chrome treats it as Lax, other browsers send it from any site)]"},
		{"no origin check, a SameSite=Lax session", fakeWS{check: "none", auth: true, sameSite: "Lax"}, "[http.websocket.cswsh-same-site any origin cookies=sid (SameSite=lax)]"},
		{"no origin check, SameSite=None", fakeWS{check: "none", auth: true, sameSite: "None"}, "[http.websocket.cswsh any origin cookies=sid (SameSite=none)]"},
		{"origin checked by prefix", fakeWS{check: "prefix", auth: true}, "[http.websocket.cswsh the site's name followed by another domain (an allow-list checked by prefix) cookies=sid (no SameSite: Chrome treats it as Lax, other browsers send it from any site)]"},
		{"origin checked by prefix, a SameSite=Lax session", fakeWS{check: "prefix", auth: true, sameSite: "Lax"}, "[http.websocket.origin-not-checked the site's name followed by another domain (an allow-list checked by prefix) cookies=sid (SameSite=lax)]"},
		{"origin checked exactly", fakeWS{check: "exact", auth: true}, "[]"},
		{"origin checked after switching protocols", fakeWS{check: "after", auth: true}, "[]"},
		{"no origin check, no cookies used", fakeWS{check: "none"}, "[http.websocket.origin-not-checked any origin cookies=the socket answered the same without the browser's cookies (sid, theme)]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.site.handler())
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, WebSocket{})
			var got []string
			for _, f := range rep.Findings {
				if strings.HasPrefix(f.RuleID, "http.websocket.") {
					if f.Location.URL != "ws"+strings.TrimPrefix(srv.URL, "http")+"/live" {
						t.Errorf("location %s", f.Location.URL)
					}
					got = append(got, f.RuleID+" "+f.Evidence.Data["accepted"]+" cookies="+f.Evidence.Data["cookies"])
				}
			}
			sort.Strings(got)
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got %v\nwant %s", got, tt.want)
			}
			obs := enginetest.Observations(rep, "websocket")
			if len(obs) != 1 {
				t.Errorf("observations: %+v", obs)
			}
		})
	}
}

func TestWSFind(t *testing.T) {
	t.Parallel()
	tests := []struct{ body, want string }{
		{`const s = new WebSocket("wss://app.example.com/live/feed?room=1");`, "[wss://app.example.com/live/feed?room=1 ]"},
		{"const s = new WebSocket(`${proto}//${location.host}/api/ws`);", "[/api/ws ]"},
		{`ws = new WebSocket((location.protocol == 'https:' ? 'wss://' : 'ws://') + location.host + '/ws/chat/' + room + '/');`, "[/ws/chat/  /ws/chat/ ]"},
		{`<script src="/socket.io/socket.io.js"></script><script>const socket = io();</script>`, "[/socket.io/?EIO=4&transport=websocket socket.io]"},
		{`const socket = io({ path: "/realtime/socket.io" });`, "[/socket.io/?EIO=4&transport=websocket socket.io /realtime/socket.io/?EIO=4&transport=websocket socket.io]"},
		{`new signalR.HubConnectionBuilder().withUrl("/hubs/chat").build()`, "[/hubs/chat signalr]"},
		{`import { createConsumer } from "@rails/actioncable"; export default createConsumer()`, "[/cable actioncable]"},
		{`let socket = new Socket("/socket", {params: {token: window.userToken}})`, "[/socket/websocket?vsn=2.0.0 phoenix]"},
		{`var sock = new SockJS('/stomp'); var client = Stomp.over(sock);`, "[/stomp/websocket stomp]"},
		{`const client = createClient({ url: 'wss://example.com/graphql' });`, "[wss://example.com/graphql  wss://example.com/graphql graphql]"},
		{`// see wss:// for secure sockets`, "[]"},
		{`for (const path of ["/open/ws", "/checked/ws"]) { const ws = new WebSocket(proto + location.host + path); }`, "[/open/ws  /checked/ws ]"},
		{`const api = "/api/orders"; const ws = new WebSocket(base + "/live/prices");`, "[/live/prices  /live/prices ]"},
	}
	for _, tt := range tests {
		var got []string
		for _, f := range wsFind(tt.body) {
			got = append(got, f.raw+" "+f.kind)
		}
		if g := fmt.Sprint(got); g != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.body, g, tt.want)
		}
	}
}

func TestWSKind(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"ws://x/socket.io/?EIO=4&transport=websocket": "socket.io",
		"wss://x/graphql":                    "graphql",
		"wss://x/cable":                      "actioncable",
		"wss://x/socket/websocket?vsn=2.0.0": "phoenix",
		"wss://x/live":                       "websocket",
	} {
		u, _ := url.Parse(raw)
		if got := wsKind(u); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// fakePlainWS is a ticker socket at /live, on a page whose script opens it
// as script says.
func fakePlainWS(script string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><script>`+script+`</script></body></html>`)
		case "/live":
			if c := httpxtest.WSUpgrade(w, r, ""); c != nil {
				defer c.Close()
				_ = c.Send(`{"ticker":"XNN"}`)
				_, _ = c.Read()
			}
		default:
			http.NotFound(w, r)
		}
	})
}

// TestWSUnencrypted: on an HTTPS site, a socket that also opens over plain
// ws:// is certain; one the code opens as ws:// that nothing answers is
// tentative; a socket only over wss://, and a plain-HTTP site, aren't
// reported.
func TestWSUnencrypted(t *testing.T) { //nolint:paralleltest // overrides wsQuiet and wsPlainHost
	old, oldPages, oldHost := wsQuiet, maxWSPages, wsPlainHost
	wsQuiet, maxWSPages = 250*time.Millisecond, 0
	t.Cleanup(func() { wsQuiet, maxWSPages, wsPlainHost = old, oldPages, oldHost })
	relative := `new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/live")`
	for _, c := range []struct {
		name       string
		tls, plain bool // the site over TLS; the socket also over plain ws://
		hardcoded  bool // the script names ws://host/live
		want       string
	}{
		{"also over ws://", true, true, false, "certain"},
		{"code says ws://, nothing there", true, false, true, "tentative"},
		{"wss:// only", true, false, false, ""},
		{"plain-HTTP site", false, true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var plainHost string
			if c.plain {
				p := httptest.NewServer(fakePlainWS(""))
				t.Cleanup(p.Close)
				plainHost = strings.TrimPrefix(p.URL, "http://")
			}
			wsPlainHost = func(*url.URL) (string, bool) { return plainHost, plainHost != "" }
			var srv *httptest.Server
			script := relative
			if c.tls {
				srv = httptest.NewUnstartedServer(nil)
				srv.StartTLS()
			} else {
				srv = httptest.NewUnstartedServer(nil)
				srv.Start()
			}
			t.Cleanup(srv.Close)
			if c.hardcoded {
				script = `new WebSocket("ws://` + srv.Listener.Addr().String() + `/live")`
			}
			srv.Config.Handler = fakePlainWS(script)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, WebSocket{})
			fs := enginetest.Find(rep, ruleWSUnencrypted)
			got := ""
			if len(fs) == 1 {
				got = fs[0].Confidence.String()
			}
			if len(fs) > 1 || got != c.want {
				t.Fatalf("got %+v", fs)
			}
		})
	}
}
