package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/wsconv"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleWSTokenInURL     = "http.websocket.token-in-url" //nolint:gosec // a rule ID, not a credential
	ruleWSSecretField    = "http.websocket.secret-field" //nolint:gosec // a rule ID, not a credential
	ruleWSUnauthenticate = "auth.websocket.unauthenticated"
	ruleWSFakeCredential = "auth.websocket.fake-credential" //nolint:gosec // a rule ID, not a credential
)

// wsCredParam names a URL parameter that carries a credential.
var wsCredParam = regexp.MustCompile(`(?i)^(access_?token|token|auth|authorization|jwt|bearer|api_?key|apikey|key|session|sid|ticket|password|pass)$`)

// wsCredField names a field of a socket's first messages that carries a
// credential: GraphQL's connection_init payload, socket.io's auth, Phoenix's
// join params, STOMP's CONNECT headers.
var wsCredField = regexp.MustCompile(`(?i)"(access_?token|token|authorization|auth_?token|jwt|bearer|api_?key|apikey|password|passcode|session)"\s*:\s*"([^"]{12,})"|` +
	`(?m)^(authorization|passcode|x-auth-token|token):\s*(\S{12,})$`)

// wsLongToken is a subprotocol that is a credential: a JWT, or a long
// random string (Sec-WebSocket-Protocol: access_token, <token>).
var wsLongToken = regexp.MustCompile(`^(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*|[A-Za-z0-9_\-.~+/=]{24,})$`)

// wsShown is a socket's URL with any credential in its query masked, for
// locations, observations, and notes.
func wsShown(u *url.URL) string {
	c := *u
	q := c.Query()
	masked := false
	for name, vs := range q {
		if len(vs) > 0 && len(vs[0]) >= 8 && wsCredParamIn(u, name) {
			q.Set(name, maskToken(vs[0]))
			masked = true
		}
	}
	if masked {
		c.RawQuery = q.Encode()
	}
	return c.String()
}

// wsCredParamIn reports whether name, in u's query, carries a credential:
// socket.io's (Engine.IO's) sid is its connection's ID, not one.
func wsCredParamIn(u *url.URL, name string) bool {
	if strings.EqualFold(name, "sid") && u.Query().Has("EIO") {
		return false
	}
	return wsCredParam.MatchString(name)
}

func maskToken(v string) string {
	if len(v) <= 6 {
		return "masked"
	}
	return v[:4] + "-masked"
}

// wsTokenInURL reports socket URLs that carry a credential in their query:
// it lands in the logs of every proxy and server it passes, and in the
// browser's history for a page that opens it.
func wsTokenInURL(env *engine.Env, urls map[string]string) {
	seen := map[string]bool{}
	for raw, source := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		for name, vs := range u.Query() {
			if len(vs) == 0 || len(vs[0]) < 12 || !wsCredParamIn(u, name) || seen[u.Host+u.Path+"|"+name] {
				continue
			}
			seen[u.Host+u.Path+"|"+name] = true
			shown := *u
			q := shown.Query()
			q.Set(name, maskToken(vs[0]))
			shown.RawQuery = q.Encode()
			env.HTTP.AddSecrets(vs[0])
			env.Emit(finding.Finding{RuleID: ruleWSTokenInURL, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: shown.String(), Parameter: name},
				Evidence: finding.Evidence{Data: map[string]string{"parameter": name, "source": source,
					"how": "the WebSocket's URL carries a credential in its " + name + " parameter (masked here)"}}})
		}
	}
}

// wsSecretFields reports secret fields (password hashes, salts, MFA and
// signing secrets) in what a socket's server sent.
func wsSecretFields(env *engine.Env, at string, messages []string, source string) {
	for _, m := range messages {
		b := bytes.TrimSpace([]byte(m))
		// socket.io and SignalR frame their JSON: 42["event",{...}], {...}\x1e.
		if i := bytes.IndexAny(b, "[{"); i > 0 && i < 4 {
			b = b[i:]
		}
		b = bytes.TrimRight(b, "\x1e")
		if !json.Valid(b) {
			continue
		}
		fields := secretFields(b)
		if len(fields) == 0 {
			continue
		}
		env.Emit(finding.Finding{RuleID: ruleWSSecretField, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: at},
			Evidence: finding.Evidence{Highlight: fields[0], Data: map[string]string{"fields": strings.Join(fields, ", "),
				"source": source, "message": maskSecretFields(string(b[:min(len(b), 600)])),
				"how": "a message the WebSocket's server sent has secret fields: " + strings.Join(fields, ", ")}}})
		return
	}
}

// wsCredential is the credential a socket's page gave it, and where.
type wsCredential struct {
	value, where string
}

// wsFindCredential returns the credential a socket the browser opened
// carried: in its URL, its subprotocols, or its first messages.
func wsFindCredential(r browser.Request, protocols []string, sent []string) *wsCredential {
	if u, err := url.Parse(r.URL); err == nil {
		for name, vs := range u.Query() {
			if len(vs) > 0 && len(vs[0]) >= 12 && wsCredParamIn(u, name) {
				return &wsCredential{vs[0], "the " + name + " parameter of its URL"}
			}
		}
	}
	for _, p := range protocols {
		if wsLongToken.MatchString(p) {
			return &wsCredential{p, "its Sec-WebSocket-Protocol"}
		}
	}
	for _, m := range sent {
		if g := wsCredField.FindStringSubmatch(m); g != nil {
			if g[2] != "" {
				return &wsCredential{g[2], "the " + g[1] + " field of its first messages"}
			}
			return &wsCredential{g[4], "the " + g[3] + " header of its first messages"}
		}
	}
	return nil
}

// wsSwap returns the socket's URL, subprotocols, and first messages with
// the credential replaced by v.
func wsSwap(u *url.URL, protocols, sent []string, old, v string) (*url.URL, []string, []string) {
	nu := *u
	if strings.Contains(nu.RawQuery, url.QueryEscape(old)) || strings.Contains(nu.RawQuery, old) {
		q := nu.Query()
		for k, vs := range q {
			for i := range vs {
				if vs[i] == old {
					vs[i] = v
				}
			}
			q[k] = vs
		}
		nu.RawQuery = q.Encode()
	}
	var ps []string
	for _, p := range protocols {
		switch {
		case p != old:
			ps = append(ps, p)
		case v != "":
			ps = append(ps, v)
		}
	}
	ms := make([]string, len(sent))
	for i, m := range sent {
		ms[i] = strings.ReplaceAll(m, old, v)
	}
	return &nu, ps, ms
}

func wsRandom(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

// wsCredentials tests the sockets the browser opened with a credential of
// their own (not cookies): their conversation is replayed from the page's
// recorded first messages, without cookies, with the credential, with none
// (emptied), and with a made-up one. Refused without and accepted with a
// made-up one is auth.websocket.fake-credential; accepted without, as with
// it, where the answer shows the scan's account, is
// auth.websocket.unauthenticated.
func wsCredentials(ctx context.Context, env *engine.Env, browsed []browser.Request) {
	origin := env.Target.Scheme + "://" + env.Target.Host
	acct := env.Settings.Auth.Primary()
	seen := map[string]bool{}
	for _, r := range browsed {
		if ctx.Err() != nil || r.Method != browser.MethodWebSocket || r.Status != 101 {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || !strings.EqualFold(u.Host, env.Target.Host) || seen[u.Path] {
			continue
		}
		var protocols, sent []string
		for k, v := range r.Headers {
			if strings.EqualFold(k, "Sec-WebSocket-Protocol") {
				for _, p := range strings.Split(v, ",") {
					if p = strings.TrimSpace(p); p != "" {
						protocols = append(protocols, p)
					}
				}
			}
		}
		for _, f := range r.Frames {
			if f.Sent && len(sent) < 3 {
				sent = append(sent, f.Data)
			}
		}
		cred := wsFindCredential(r, protocols, sent)
		if cred == nil {
			continue
		}
		seen[u.Path] = true
		env.HTTP.AddSecrets(cred.value)
		kind := wsKind(u)
		say := func(u *url.URL, protocols, frames []string) *wsTalk {
			if frames == nil {
				frames = []string{}
			}
			return wsconv.Converse(ctx, env.HTTP, u, wsconv.Options{Kind: kind, Protocols: protocols, Origin: origin, Host: env.Target.Host,
				Frames: frames, Quiet: wsQuiet, Listen: wsListen})
		}
		// With the credential, and no cookies: it must be what lets the
		// socket in.
		base := say(u, protocols, sent)
		if !base.Open() || base.Refused() || base.Text() == "" {
			continue
		}
		var got []string
		for _, m := range base.Received {
			if !m.Close {
				got = append(got, string(m.Data))
			}
		}
		wsSecretFields(env, (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(), got, "opened by "+r.Page)
		sig := (*wsTalk).Signature
		if again := say(u, protocols, sent); again.Signature() != base.Signature() {
			sig = (*wsTalk).Coarse
		}
		same := func(t *wsTalk) bool { return t.Open() && !t.Refused() && sig(t) == sig(base) }
		nu, np, ns := wsSwap(u, protocols, sent, cred.value, "")
		none := say(nu, np, ns)
		at := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
		if same(none) {
			if acct != nil && acct.EmailOf() != "" && strings.Contains(strings.ToLower(none.Text()), strings.ToLower(acct.EmailOf())) {
				env.Emit(finding.Finding{RuleID: ruleWSUnauthenticate, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: at},
					Evidence: finding.Evidence{Data: map[string]string{"credential": cred.where, "source": "opened by " + r.Page,
						"how": "without the credential the page gives it (" + cred.where + "), the WebSocket answered as with it, " +
							"with the scan's account in what it sent"}}})
			}
			continue
		}
		fake := wsRandom(max(16, len(cred.value)))
		fu, fp, fs := wsSwap(u, protocols, sent, cred.value, fake)
		if t := say(fu, fp, fs); same(t) {
			env.Emit(finding.Finding{RuleID: ruleWSFakeCredential, Confidence: finding.ConfidenceCertain, Location: finding.Location{URL: at},
				Evidence: finding.Evidence{Data: map[string]string{"credential": cred.where, "source": "opened by " + r.Page,
					"how": "without the credential the page gives it (" + cred.where + "), the WebSocket answered otherwise (" +
						none.Coarse() + "); with a made-up one of the same length, it answered as with the real one: the credential " +
						"is never checked"}}})
		}
	}
}
