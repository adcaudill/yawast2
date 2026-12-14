package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WebSocket{}) }

const (
	ruleCSWSH          = "http.websocket.cswsh"
	ruleCSWSHSameSite  = "http.websocket.cswsh-same-site"
	ruleWSOriginNotChk = "http.websocket.origin-not-checked"
	ruleWSUnencrypted  = "http.websocket.unencrypted"
)

// Budgets for http.websocket.
var (
	maxWSEndpoints = 8
	// wsQuiet is how long a conversation waits for the next message, and
	// wsListen the longest it listens.
	wsQuiet  = 700 * time.Millisecond
	wsListen = 2500 * time.Millisecond
)

// WebSocket finds cross-site WebSocket hijacking: a WebSocket that accepts
// a handshake from another site's page, and knows who is connecting by
// the cookies the browser sends with it. A page on any site can then open
// it as its visitor, and read and send what the visitor can.
//
// Endpoints come from the browser (sockets pages opened while rendered,
// with the subprotocols they asked for), from the site's pages and
// scripts (new WebSocket(...), ws:// and wss:// URLs, and the clients of
// socket.io, SignalR, ActionCable, Phoenix, SockJS, STOMP, and GraphQL
// subscriptions), and from a few usual paths.
//
// Each endpoint is opened as the site's own page would open it, with the
// site's origin and the cookies a browser has (the scan's session, or the
// cookies the site's pages set), and the framework's first message, which
// every client sends and which changes nothing (socket.io's namespace
// connect, GraphQL's connection_init, STOMP's CONNECT, SignalR's protocol
// handshake). What the server answers is the baseline; it's taken twice,
// to know what changes from one connection to the next (IDs, times).
//
// Then the same conversation from other origins: a random one, "null",
// and look-alikes (the site's name followed by another domain, another
// domain ending in the site's, an unanchored subdomain pattern); failing
// those, a subdomain and the site over http://. An origin is accepted only
// when its conversation matches the baseline: a server that switches
// protocols and then closes the connection, or answers with an error,
// refused it (as Socket.IO's allowRequest, ActionCable, and applications
// checking the origin after the handshake do).
//
// An accepted origin is cross-site WebSocket hijacking when the socket
// depends on the cookies: the conversation from that origin without them
// differs (refused, or another answer), and is the same twice. Severity
// follows the cookies it depends on (found one at a time, when there are
// a few): with SameSite=Lax or Strict, browsers send them only from the
// site's own subdomains. An accepted origin without cookies that matter
// is reported as a low finding: the socket can't tell sites apart.
type WebSocket struct{}

func (WebSocket) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.websocket",
		Name: "Cross-site WebSocket hijacking",
		Description: "Finds the site's WebSockets (opened by pages in the browser, in scripts, and at usual paths) and " +
			"opens each from other origins (random, null, look-alikes, subdomains, http://), with and without the " +
			"browser's cookies, to find sockets another site's page can use as its visitor; and, on HTTPS sites, " +
			"sockets that also open, or that the site's code opens, over unencrypted ws://.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"websocket", "cors", "csrf"},
		Rules:         []string{ruleCSWSH, ruleCSWSHSameSite, ruleWSOriginNotChk, ruleWSUnencrypted},
		Observes:      []string{"websocket"},
	}
}

// wsEndpoint is a WebSocket to test.
type wsEndpoint struct {
	u         *url.URL // ws: or wss:
	kind      string   // websocket, socket.io, signalr, actioncable, phoenix, sockjs, stomp, graphql
	protocols []string
	source    string
	// plain is where the site's code gives the socket's URL as ws://,
	// on an HTTPS site.
	plain string
}

func (WebSocket) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	browsed := wsBrowse(ctx, env)
	eps, others := wsEndpoints(env, browsed)
	if len(others) > 0 {
		env.Note("the site's scripts open WebSockets on other hosts (" + strings.Join(others, ", ") +
			"); they weren't tested: scan them as targets of their own")
	}
	cookies, names := wsCookies(env)
	for _, ep := range eps {
		if err := ctx.Err(); err != nil {
			return err
		}
		testWS(ctx, env, ep, cookies, names)
	}
	return nil
}

// Patterns for WebSockets in pages and scripts.
var (
	wsLiteral   = regexp.MustCompile(`\bwss?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s'"\x60<>\\()]*)?`)
	wsNew       = regexp.MustCompile(`new\s+(?:Reconnecting)?WebSocket\s*\(([^;]{0,300})`)
	wsArgPath   = regexp.MustCompile(`(?:['"\x60]|\})(/[A-Za-z0-9_\-./~%]*[A-Za-z0-9_\-/~])`)
	wsSocketIO  = regexp.MustCompile(`socket\.io(?:\.min)?\.js|socket\.io-client|engine\.io-client|\bio\.connect\(|\bio\(\s*\{`)
	wsIOPath    = regexp.MustCompile(`\bpath\s*:\s*['"](/[A-Za-z0-9_\-./]+)['"]`)
	wsSignalR   = regexp.MustCompile(`HubConnectionBuilder\(\)[\s\S]{0,200}?\.withUrl\(\s*['"\x60]([^'"\x60]+)['"\x60]`)
	wsCable     = regexp.MustCompile(`createConsumer\(\s*(?:['"\x60]([^'"\x60]*)['"\x60])?\s*\)`)
	wsCableMeta = regexp.MustCompile(`(?i)<meta[^>]+name=["']action-cable-url["'][^>]+content=["']([^"']+)["']`)
	wsPhoenix   = regexp.MustCompile(`new\s+(?:Phoenix\.)?Socket\(\s*['"\x60](/[^'"\x60]+)['"\x60]`)
	wsSockJS    = regexp.MustCompile(`new\s+SockJS\(\s*['"\x60]([^'"\x60]+)['"\x60]`)
	wsStomp     = regexp.MustCompile(`brokerURL\s*:\s*['"\x60]([^'"\x60]+)['"\x60]`)
	wsGraphQL   = regexp.MustCompile(`createClient\(\s*\{\s*url\s*:\s*['"\x60]([^'"\x60]+)['"\x60]`)
	wsStompUse  = regexp.MustCompile(`Stomp\.over|@stomp/stompjs|stompClient`)
	wsNewAny    = regexp.MustCompile(`new\s+(?:Reconnecting)?WebSocket\s*\(`)
	// wsPathLiteral is a quoted path whose name suggests a socket.
	wsPathLiteral = regexp.MustCompile(`['"\x60](/[A-Za-z0-9_\-/.]*(?i:ws|socket|live|stream|realtime|cable|hub|events|notif|chat|feed|push)[A-Za-z0-9_\-/.]*)['"\x60]`)
	// wsClient recognizes pages and scripts that open WebSockets.
	wsClient = regexp.MustCompile(`\bWebSocket\s*\(|socket\.io|HubConnectionBuilder|createConsumer\(|SockJS|@stomp/stompjs|StompJs|Stomp\.over|graphql-ws|new\s+(?:Phoenix\.)?Socket\(`)
)

// maxWSLiterals bounds the path-like literals tried from one script.
const maxWSLiterals = 8

// maxWSPages bounds the pages loaded in the browser to see the sockets
// they open (0 turns it off).
var maxWSPages = 5

// wsUsual are paths WebSockets are often at, tried at the site's root.
var wsUsual = []wsEndpoint{
	{u: &url.URL{Path: "/ws"}, kind: "websocket"},
	{u: &url.URL{Path: "/websocket"}, kind: "websocket"},
	{u: &url.URL{Path: "/socket.io/", RawQuery: "EIO=4&transport=websocket"}, kind: "socket.io"},
	{u: &url.URL{Path: "/cable"}, kind: "actioncable"},
	{u: &url.URL{Path: "/graphql"}, kind: "graphql"},
}

// wsEndpoints returns the endpoints to test on the target's host, and the
// other hosts scripts open WebSockets on.
func wsEndpoints(env *engine.Env, browsed []browser.Request) (eps []wsEndpoint, others []string) {
	seen := map[string]int{}
	otherSet := map[string]bool{}
	add := func(base *url.URL, raw, kind, source string, protocols []string) {
		u, err := base.Parse(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		plain := ""
		if strings.EqualFold(u.Scheme, "ws") && strings.EqualFold(env.Target.Scheme, "https") {
			plain = source
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "ws":
			u.Scheme = "ws"
		case "https", "wss":
			u.Scheme = "wss"
		default:
			return
		}
		if plain != "" {
			u.Scheme = "wss" // the HTTPS site's socket is tested as it should be; wsUnencrypted reports the ws://
		}
		if !strings.EqualFold(u.Host, env.Target.Host) {
			// The site's other hosts are noted; others (a library's
			// examples, a developer's localhost) are nothing to the site.
			if d := siteDomain(strings.ToLower(env.Target.Hostname())); d != "" && strings.HasSuffix(strings.ToLower(u.Hostname()), d) {
				otherSet[u.Host] = true
			}
			return
		}
		u.Fragment = ""
		if kind == "" {
			kind = wsKind(u)
		}
		if kind == "socket.io" && !strings.Contains(u.RawQuery, "transport=websocket") {
			u.RawQuery = "EIO=4&transport=websocket"
		}
		k := u.Path + "?" + u.RawQuery
		if i, ok := seen[k]; ok {
			if eps[i].plain == "" {
				eps[i].plain = plain
			}
			if len(eps[i].protocols) == 0 {
				eps[i].protocols = protocols
			}
			if eps[i].kind == "websocket" {
				eps[i].kind = kind // a client's pattern says more than the URL
			}
			return
		}
		seen[k] = len(eps)
		eps = append(eps, wsEndpoint{u: u, kind: kind, protocols: protocols, source: source, plain: plain})
	}
	// Sockets the pages opened in the browser come first: they are real.
	for _, r := range append(engine.Slice(env.KB, facts.APIRequests), browsed...) {
		if r.Method != browser.MethodWebSocket {
			continue
		}
		var protocols []string
		for k, v := range r.Headers {
			if strings.EqualFold(k, "Sec-WebSocket-Protocol") {
				for _, p := range strings.Split(v, ",") {
					if p = strings.TrimSpace(p); p != "" {
						protocols = append(protocols, p)
					}
				}
			}
		}
		add(env.Target, r.URL, "", "opened by "+r.Page+" in the browser", protocols)
	}
	sources := slices.Clone(pages(env))
	sources = append(sources, engine.Slice(env.KB, facts.Scripts)...)
	for _, ex := range sources {
		if !sameHost(env.Target, ex.Request.URL) && !isScript(ex) {
			continue
		}
		for _, f := range wsFind(string(ex.Body)) {
			add(ex.Request.URL, f.raw, f.kind, ex.Request.URL.String(), nil)
		}
	}
	for _, p := range wsUsual {
		if len(eps) >= maxWSEndpoints {
			break
		}
		add(env.Target, (&url.URL{Path: p.u.Path, RawQuery: p.u.RawQuery}).String(), p.kind, "a usual path", nil)
	}
	if len(eps) > maxWSEndpoints {
		eps = eps[:maxWSEndpoints]
	}
	for h := range otherSet {
		others = append(others, h)
	}
	sort.Strings(others)
	return eps, others
}

// wsBrowse loads the pages that use a WebSocket client (in their own HTML
// or a script of the site's they load) in the browser, when there is one,
// and returns the sockets they opened: paths built at run time are found
// only this way. Pages discovery.render loaded are skipped.
func wsBrowse(ctx context.Context, env *engine.Env) []browser.Request {
	if maxWSPages == 0 {
		return nil
	}
	rendered := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		rendered[r.Page] = true
	}
	clients := map[string]bool{}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if wsClient.Match(ex.Body) {
			clients[ex.Request.URL.String()] = true
		}
	}
	var todo []string
	for _, ex := range pages(env) {
		u := ex.Request.URL.String()
		if len(todo) == maxWSPages || !isHTML(ex) || !sameHost(env.Target, ex.Request.URL) || ex.Response.StatusCode >= 300 || rendered[u] {
			continue
		}
		uses := wsClient.Match(ex.Body)
		for _, r := range htmlx.Resources(ex.Request.URL, ex.Body) {
			uses = uses || clients[r.URL.String()]
		}
		if uses {
			todo = append(todo, u)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note(strconv.Itoa(len(todo)) + " pages use a WebSocket client, and their scripts may build the sockets' addresses as they run; " +
			"install Chrome or Chromium, or set --browser, so http.websocket can see the sockets they open")
		return nil
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); pages using a WebSocket client were not loaded to see the sockets they open")
		return nil
	}
	defer tab.Close()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, env.Target.Hostname()) })
	var out []browser.Request
	for _, u := range todo {
		if ctx.Err() != nil {
			break
		}
		_ = tab.Navigate(ctx, u)
		for _, r := range tab.Requests() {
			if r.Method == browser.MethodWebSocket {
				out = append(out, r)
			}
		}
	}
	return out
}

// wsFound is a WebSocket URL (absolute, or relative to the page) in a page
// or script, and the client that opens it, when known.
type wsFound struct{ raw, kind string }

// wsFind finds WebSockets in a page or script.
func wsFind(body string) []wsFound {
	var out []wsFound
	stomp := wsStompUse.MatchString(body)
	for _, m := range wsLiteral.FindAllString(body, -1) {
		// A bare scheme and host as a prefix ("wss://" + host + path) has
		// nothing after it to use; a host alone is the site's root.
		if strings.HasSuffix(m, "://") {
			continue
		}
		out = append(out, wsFound{raw: m})
	}
	// A path built at run time ("/rooms/" + name, or from a list): the
	// path-like literals of a script that opens WebSockets.
	if wsNewAny.MatchString(body) {
		n := 0
		for _, m := range wsPathLiteral.FindAllStringSubmatch(body, -1) {
			if n == maxWSLiterals {
				break
			}
			out = append(out, wsFound{raw: m[1]})
			n++
		}
	}
	for _, m := range wsNew.FindAllStringSubmatch(body, -1) {
		for _, p := range wsArgPath.FindAllStringSubmatch(m[1], -1) {
			if !strings.HasPrefix(p[1], "//") && p[1] != "/" {
				out = append(out, wsFound{raw: p[1]})
				break
			}
		}
	}
	if wsSocketIO.MatchString(body) {
		// Each path a client names, and the default one.
		paths := []string{"/socket.io/"}
		for _, m := range wsIOPath.FindAllStringSubmatch(body, -1) {
			if strings.Contains(strings.ToLower(m[1]), "socket") {
				paths = append(paths, strings.TrimSuffix(m[1], "/")+"/")
			}
		}
		for _, p := range slices.Compact(paths) {
			out = append(out, wsFound{raw: p + "?EIO=4&transport=websocket", kind: "socket.io"})
		}
	}
	for _, m := range wsSignalR.FindAllStringSubmatch(body, -1) {
		out = append(out, wsFound{raw: m[1], kind: "signalr"})
	}
	for _, m := range wsCable.FindAllStringSubmatch(body, -1) {
		p := m[1]
		if p == "" {
			p = "/cable"
		}
		out = append(out, wsFound{raw: p, kind: "actioncable"})
	}
	for _, m := range wsCableMeta.FindAllStringSubmatch(body, -1) {
		out = append(out, wsFound{raw: m[1], kind: "actioncable"})
	}
	for _, m := range wsPhoenix.FindAllStringSubmatch(body, -1) {
		out = append(out, wsFound{raw: strings.TrimSuffix(m[1], "/") + "/websocket?vsn=2.0.0", kind: "phoenix"})
	}
	for _, m := range wsSockJS.FindAllStringSubmatch(body, -1) {
		kind := "sockjs"
		if stomp {
			kind = "stomp"
		}
		out = append(out, wsFound{raw: strings.TrimSuffix(m[1], "/") + "/websocket", kind: kind})
	}
	for _, m := range wsStomp.FindAllStringSubmatch(body, -1) {
		out = append(out, wsFound{raw: m[1], kind: "stomp"})
	}
	for _, m := range wsGraphQL.FindAllStringSubmatch(body, -1) {
		out = append(out, wsFound{raw: m[1], kind: "graphql"})
	}
	return out
}

// wsKind recognizes the framework from the URL.
func wsKind(u *url.URL) string {
	p := strings.ToLower(u.Path)
	switch {
	case strings.Contains(p, "/socket.io"):
		return "socket.io"
	case strings.Contains(p, "graphql"):
		return "graphql"
	case strings.HasSuffix(p, "/cable"):
		return "actioncable"
	case strings.HasSuffix(p, "/websocket") && strings.Contains(u.RawQuery, "vsn="):
		return "phoenix"
	}
	return "websocket"
}

// wsProtocols are the subprotocols each framework's client asks for, when
// the browser didn't show them.
var wsProtocols = map[string][][]string{
	"graphql":     {{"graphql-transport-ws"}, {"graphql-ws"}},
	"actioncable": {{"actioncable-v1-json", "actioncable-unsupported"}},
	"stomp":       {{"v12.stomp", "v11.stomp", "v10.stomp"}, nil},
}

// wsHello is the first message a framework's client sends: it changes
// nothing, and the server's answer to it shows whether it accepts the
// connection. For socket.io it is sent after the server's open packet.
func wsHello(kind, protocol, host string) string {
	switch kind {
	case "socket.io":
		return "40"
	case "graphql":
		return `{"type":"connection_init","payload":{}}`
	case "stomp":
		return "CONNECT\naccept-version:1.2,1.1,1.0\nheart-beat:0,0\nhost:" + host + "\n\n\x00"
	case "signalr":
		return `{"protocol":"json","version":1}` + "\x1e"
	}
	if strings.Contains(protocol, "stomp") {
		return wsHello("stomp", "", host)
	}
	return ""
}

// wsTalk is one conversation with an endpoint.
type wsTalk struct {
	origin, cookie string
	status         int
	ex             *httpx.Exchange
	received       []httpx.WSMessage
}

// open reports whether the server switched protocols.
func (t *wsTalk) open() bool { return t.status == http.StatusSwitchingProtocols }

// signature is what the conversation showed, without what changes from one
// connection to the next (IDs, times, tokens).
func (t *wsTalk) signature() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(t.status))
	for _, m := range t.received {
		b.WriteString("|")
		if m.Close {
			b.WriteString("close " + strconv.Itoa(m.Code))
			continue
		}
		b.WriteString(wsNormalize(string(m.Data)))
	}
	return b.String()
}

var (
	wsUUID   = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	wsToken  = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{16,}`)
	wsHex    = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b`)
	wsNumber = regexp.MustCompile(`\d+`)
)

func wsNormalize(s string) string {
	s = wsUUID.ReplaceAllString(s, "U")
	s = wsToken.ReplaceAllString(s, "T")
	s = wsHex.ReplaceAllString(s, "H")
	return wsNumber.ReplaceAllString(s, "N")
}

// coarse is the signature without the messages' content: whether the
// server switched protocols, how many messages it sent, and how it closed.
func (t *wsTalk) coarse() string {
	s := strconv.Itoa(t.status)
	n := 0
	for _, m := range t.received {
		if m.Close {
			s += "|close " + strconv.Itoa(m.Code)
			continue
		}
		n++
	}
	return s + "|" + strconv.Itoa(min(n, 1))
}

// refused reports whether the server closed the connection with an error
// (a policy violation, an application's 4xxx code) rather than normally.
func (t *wsTalk) refused() bool {
	for _, m := range t.received {
		if m.Close && m.Code != 1000 && m.Code != 1001 && m.Code != 0 {
			return true
		}
	}
	return false
}

// talk opens ep from origin with cookie, says the framework's hello, and
// listens.
func talk(ctx context.Context, env *engine.Env, ep wsEndpoint, protocols []string, origin, cookie string) *wsTalk {
	t := &wsTalk{origin: origin, cookie: cookie}
	ws, ex, err := env.HTTP.WebSocket(httpx.Unwatched(ctx), ep.u, httpx.WSOptions{Origin: origin, Protocols: protocols, Cookie: cookie})
	t.ex = ex
	if ex != nil {
		t.status = ex.Response.StatusCode
	}
	if err != nil {
		// No answer, or a 101 that isn't a WebSocket (a wrong
		// Sec-WebSocket-Accept): not opened.
		if !errors.Is(err, httpx.ErrNotUpgraded) || t.open() {
			t.status = -1
		}
		return t
	}
	defer func() { _ = ws.Close() }()
	listen := func() {
		deadline := time.Now().Add(wsListen)
		for time.Now().Before(deadline) {
			got := ws.Receive(ctx, wsQuiet, 10)
			t.received = append(t.received, got...)
			if len(got) == 0 || ws.Closed() || len(t.received) >= 10 {
				return
			}
		}
	}
	hello := wsHello(ep.kind, ws.Protocol, env.Target.Host)
	if ep.kind == "socket.io" {
		listen() // the open packet first
		if !ws.Closed() {
			_ = ws.Send(hello)
			listen()
		}
	} else {
		if hello != "" {
			_ = ws.Send(hello)
		}
		listen()
	}
	ev := ws.Evidence()
	t.ex = &ev
	return t
}

// wsCookies returns the cookies a browser would send to the site (the
// scan's session and --cookie, or else the cookies the site's pages set),
// as a Cookie header value, and their names.
func wsCookies(env *engine.Env) (string, []string) {
	header := env.HTTP.Cookie()
	if s := env.HTTP.Session(); s != nil && s.Cookie != "" {
		if header != "" {
			header += "; "
		}
		header += s.Cookie
	}
	if header == "" {
		seen := map[string]bool{}
		var parts []string
		for _, ex := range pages(env) {
			if !strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
				continue
			}
			for _, raw := range ex.Response.Header.Values("Set-Cookie") {
				c, err := http.ParseSetCookie(raw)
				if err != nil || c.Value == "" || seen[c.Name] || c.MaxAge < 0 {
					continue
				}
				seen[c.Name] = true
				parts = append(parts, c.Name+"="+c.Value)
			}
		}
		header = strings.Join(parts, "; ")
	}
	var names []string
	for _, part := range strings.Split(header, ";") {
		if n, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return header, names
}

// cookieSubset returns the cookies of header named in names.
func cookieSubset(header string, names ...string) string {
	var out []string
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if n, _, ok := strings.Cut(part, "="); ok && slices.Contains(names, n) {
			out = append(out, part)
		}
	}
	return strings.Join(out, "; ")
}

// cookieSameSite returns the SameSite attribute of each cookie ("lax",
// "strict", "none", or "" when set without one): as the page source (where
// the socket was found) set it, or else the weakest any page set it with,
// as a visitor may have that one. Cookies never seen being set aren't in it.
func cookieSameSite(env *engine.Env, source string) map[string]string {
	rank := map[string]int{"none": 0, "": 1, "lax": 2, "strict": 3}
	out, fromSource := map[string]string{}, map[string]bool{}
	for _, ex := range pages(env) {
		own := ex.Request.URL.String() == source
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(raw)
			if err != nil || (fromSource[c.Name] && !own) {
				continue
			}
			a := ""
			switch c.SameSite {
			case http.SameSiteLaxMode:
				a = "lax"
			case http.SameSiteStrictMode:
				a = "strict"
			case http.SameSiteNoneMode:
				a = "none"
			}
			if prev, ok := out[c.Name]; own || !ok || rank[a] < rank[prev] {
				out[c.Name] = a
			}
			if own {
				fromSource[c.Name] = true
			}
		}
	}
	return out
}

// maxCookieBisect bounds the cookies tried one at a time to find those the
// socket depends on; more are halved first.
const maxCookieBisect = 6

func testWS(ctx context.Context, env *engine.Env, ep wsEndpoint, cookies string, names []string) {
	origin := env.Target.Scheme + "://" + env.Target.Host
	// The site's own page, with the browser's cookies: the subprotocols
	// the browser asked for, or the framework's, or none.
	candidates := [][]string{ep.protocols}
	if len(ep.protocols) == 0 {
		candidates = append(slices.Clone(wsProtocols[ep.kind]), nil)
	}
	var base *wsTalk
	var protocols []string
	for _, p := range candidates {
		if base = talk(ctx, env, ep, p, origin, cookies); base.open() {
			protocols = p
			break
		}
	}
	if base == nil || !base.open() {
		return // not a WebSocket, or not one the site's page can open this way
	}
	if base.refused() {
		env.Log.Debug("websocket refused the site's own origin", "url", ep.u)
		return
	}
	wsUnencrypted(ctx, env, ep, protocols, origin, cookies, base)
	// What changes from one connection to the next: when the server's
	// answers differ for the same origin and cookies, only their shape is
	// compared.
	coarseMode := false
	sig := (*wsTalk).signature
	if again := talk(ctx, env, ep, protocols, origin, cookies); again.signature() != base.signature() {
		sig, coarseMode = (*wsTalk).coarse, true
		if again.coarse() != base.coarse() {
			env.Note("the WebSocket at " + ep.u.String() + " answers differently each time it is opened; it wasn't tested")
			return
		}
	}
	accepted := func(t *wsTalk) bool { return t.open() && !t.refused() && sig(t) == sig(base) }

	anyone, trusted := wsOrigins(env.Target)
	var hit *wsTalk
	var hitKind string
	hitAny, hitSub := false, false // a random origin, or a subdomain, was accepted
	for i, o := range anyone {
		if t := talk(ctx, env, ep, protocols, o.origin, cookies); accepted(t) {
			hit, hitKind, hitAny = t, o.kind, i == 0
			break
		}
	}
	sameSiteOnly := false
	if hit == nil {
		for _, o := range trusted {
			if t := talk(ctx, env, ep, protocols, o.origin, cookies); accepted(t) {
				hit, hitKind, sameSiteOnly, hitSub = t, o.kind, true, o.rule == ruleCORSSubdomain
				break
			}
		}
	}
	// subdomainAccepted reports whether a page on one of the site's
	// subdomains can open the socket: known when any origin or a subdomain
	// was accepted, and otherwise tried.
	subdomainAccepted := func() bool {
		if hitAny || hitSub {
			return true
		}
		for _, o := range trusted {
			if o.rule == ruleCORSSubdomain {
				return accepted(talk(ctx, env, ep, protocols, o.origin, cookies))
			}
		}
		return false
	}
	obs := finding.Observation{Kind: "websocket", Subject: ep.u.String(), Value: "checks the origin",
		Data: map[string]string{"framework": ep.kind, "found": ep.source}}
	if ws := base.ex.Response.Header.Get("Sec-WebSocket-Protocol"); ws != "" {
		obs.Data["protocol"] = ws
	}
	if hit == nil {
		env.Observe(obs)
		return
	}
	obs.Value = "accepts " + hitKind
	env.Observe(obs)

	// Does the socket depend on the cookies? The same origin without them
	// must answer differently, and the same twice.
	var bare *wsTalk
	relies := false
	if cookies != "" {
		bare = talk(ctx, env, ep, protocols, hit.origin, "")
		again := talk(ctx, env, ep, protocols, hit.origin, "")
		relies = sig(again) == sig(bare) && sig(bare) != sig(hit)
		if !relies && !coarseMode && again.signature() != bare.signature() {
			relies = again.coarse() == bare.coarse() && bare.coarse() != hit.coarse()
		}
	}
	data := map[string]string{"origin": hit.origin, "accepted": hitKind, "framework": ep.kind, "found": ep.source,
		"site_origin": origin}
	if protocols != nil {
		data["protocols"] = strings.Join(protocols, ", ")
	}
	related := []finding.Exchange{base.ex.Exchange("The site's own origin (" + origin + "), with the cookies")}
	loc := finding.Location{URL: ep.u.String(), Method: http.MethodGet}
	if !relies {
		if sameSiteOnly {
			return // a subdomain or http:// accepted, and nothing to take
		}
		ev := hit.ex.Evidence()
		ev.Payload = "Origin: " + hit.origin
		ev.Related = related
		if cookies == "" {
			data["cookies"] = "none: the scan had no session, and the site's pages set no cookies"
		} else {
			data["cookies"] = "the socket answered the same without the browser's cookies (" + cookieList(names) + ")"
			ev.Related = append(ev.Related, bare.ex.Exchange("The same origin without cookies"))
		}
		ev.Data = data
		env.Emit(finding.Finding{RuleID: ruleWSOriginNotChk, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
		return
	}

	// The cookies it depends on: halves of them while one half alone
	// answers as all of them do, then one at a time.
	same := func(set []string) bool {
		return sig(talk(ctx, env, ep, protocols, hit.origin, cookieSubset(cookies, set...))) == sig(hit)
	}
	needed := names
	for len(needed) > maxCookieBisect {
		half := len(needed) / 2
		switch {
		case same(needed[:half]):
			needed = needed[:half]
		case same(needed[half:]):
			needed = needed[half:]
		default:
			half = 0
		}
		if half == 0 {
			break
		}
	}
	if len(needed) > 1 && len(needed) <= maxCookieBisect {
		var alone []string
		for _, n := range needed {
			if same([]string{n}) {
				alone = append(alone, n)
			}
		}
		if len(alone) > 0 {
			needed = alone
		}
	}
	// The evidence: the handshake with only those cookies, when it answers
	// as all of them do.
	if len(needed) < len(names) {
		if t := talk(ctx, env, ep, protocols, hit.origin, cookieSubset(cookies, needed...)); sig(t) == sig(hit) {
			hit = t
		}
	}
	attrs := cookieSameSite(env, ep.source)
	var desc []string
	protected := len(needed) > 0
	for _, n := range needed {
		a, seen := attrs[n]
		switch {
		case !seen:
			desc = append(desc, n+" (SameSite not seen)")
			protected = false
		case a == "":
			desc = append(desc, n+" (no SameSite: Chrome treats it as Lax, other browsers send it from any site)")
			protected = false
		default:
			desc = append(desc, n+" (SameSite="+a+")")
			if a == "none" {
				protected = false
			}
		}
	}
	data["cookies"] = strings.Join(desc, ", ")
	data["shown"] = "the socket answered " + hitKind + " (" + hit.origin + ") as it answers the site's own pages, " +
		"and answered differently without the cookies"
	if info, ok := engine.Get(env.KB, facts.Session); ok && len(info.User) >= 3 {
		if strings.Contains(wsText(hit), info.User) && !strings.Contains(wsText(bare), info.User) {
			data["account"] = "the answer from " + hit.origin + " names the scan's account (" + info.User + ")"
		}
	}
	rule := ruleCSWSH
	switch {
	case protected && !subdomainAccepted():
		// Browsers send the cookies only from the site's own subdomains
		// (and not from http:// to https://), and none of those was accepted.
		rule = ruleWSOriginNotChk
		data["reach"] = "the socket accepted " + hitKind + ", but the cookies it depends on are SameSite, so browsers don't send them from there, " +
			"and a subdomain of the site wasn't accepted"
	case protected:
		rule = ruleCSWSHSameSite
		data["reach"] = "the cookies it depends on are SameSite: browsers send them only from the site's own subdomains, which the socket accepts"
	case sameSiteOnly:
		rule = ruleCSWSHSameSite
		data["reach"] = "only " + hitKind + " was accepted: a page there (a subdomain taken over or with XSS, or an attacker on the network for http://) can use the socket as its visitor"
	}
	ev := hit.ex.Evidence()
	ev.Payload = "Origin: " + hit.origin
	ev.Related = append(slices.Clone(related), bare.ex.Exchange("The same origin without cookies"))
	ev.Data = data
	conf := finding.ConfidenceCertain
	if rule == ruleWSOriginNotChk {
		conf = finding.ConfidenceFirm
	}
	env.Emit(finding.Finding{RuleID: rule, Confidence: conf, Location: loc, Evidence: ev})
}

// wsOrigins are corsOrigins in the site's own scheme: an origin check by
// prefix compares with the site's origin, scheme included.
func wsOrigins(target *url.URL) (anyone, trusted []corsOrigin) {
	anyone, trusted = corsOrigins(target)
	scheme := strings.ToLower(target.Scheme) + "://"
	for i := range anyone {
		anyone[i].origin = strings.Replace(anyone[i].origin, "https://", scheme, 1)
	}
	for i := range trusted {
		if trusted[i].rule != ruleCORSInsecure {
			trusted[i].origin = strings.Replace(trusted[i].origin, "https://", scheme, 1)
		}
	}
	return anyone, trusted
}

// cookieList names the cookies, or counts them when there are many.
func cookieList(names []string) string {
	if len(names) > maxCookieBisect {
		return strconv.Itoa(len(names)) + " cookies"
	}
	return strings.Join(names, ", ")
}

// wsText is the text the server sent.
func wsText(t *wsTalk) string {
	if t == nil {
		return ""
	}
	var b strings.Builder
	for _, m := range t.received {
		b.Write(m.Data)
		b.WriteByte('\n')
	}
	return b.String()
}

// wsPlainHost is where a wss:// socket would be over plain ws://: the
// same host on port 80. A socket on another port shares it with TLS, and
// has none.
var wsPlainHost = func(u *url.URL) (string, bool) {
	if u.Port() == "" || u.Port() == "443" {
		return u.Hostname(), true
	}
	return "", false
}

// wsUnencrypted reports, on an HTTPS site, a socket that also opens over
// plain ws:// (its messages, and the cookies sent with its handshake,
// readable and changeable on the network), or that the site's code opens
// over ws:// (refused by browsers on HTTPS pages as mixed content, or
// working where the site is also served over HTTP). base is the site's
// own conversation, which opened.
func wsUnencrypted(ctx context.Context, env *engine.Env, ep wsEndpoint, protocols []string, origin, cookies string, base *wsTalk) {
	if !strings.EqualFold(env.Target.Scheme, "https") {
		return // a plain-HTTP site's sockets are as plain as it is (http.https.missing)
	}
	var opened *wsTalk
	var at *url.URL
	switch host, ok := wsPlainHost(ep.u); {
	case strings.EqualFold(ep.u.Scheme, "ws"):
		opened, at = base, ep.u
	case ok:
		u := *ep.u
		u.Scheme, u.Host = "ws", host
		plain := ep
		plain.u = &u
		if t := talk(ctx, env, plain, protocols, origin, cookies); t.open() && !t.refused() {
			opened, at = t, &u
		}
	}
	if opened == nil && ep.plain == "" {
		return
	}
	data := map[string]string{"socket": ep.u.String(), "kind": ep.kind}
	conf := finding.ConfidenceTentative
	loc := ep.u.String()
	var ev finding.Evidence
	if opened != nil {
		conf, loc = finding.ConfidenceCertain, at.String()
		data["how"] = "the socket opens over unencrypted " + at.String()
		if opened.ex != nil {
			ev = opened.ex.Evidence()
		}
	} else {
		data["how"] = "the site's code opens it over ws://, which browsers refuse on HTTPS pages; nothing answered there"
	}
	if ep.plain != "" {
		data["ws_url_in"] = ep.plain
	}
	ev.Data = data
	env.Emit(finding.Finding{RuleID: ruleWSUnencrypted, Confidence: conf, Location: finding.Location{URL: loc},
		Key: ep.u.Path, Evidence: ev})
}
