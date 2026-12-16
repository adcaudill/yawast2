package auth

import (
	"context"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/wsconv"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleWSAfterSignOut = "auth.session.websocket-after-sign-out"

// How long a socket conversation listens, and the sockets tried.
var (
	wsQuiet       = 700 * time.Millisecond
	wsListen      = 2500 * time.Millisecond
	maxSignOutWSs = 4
)

// socketBase is a socket that answers the signed-in session otherwise than
// a visitor without cookies: what it answers the session, and how
// conversations are compared (exactly, or by their shape when they change
// from one connection to the next).
type socketBase struct {
	ep     facts.WebSocketEndpoint
	signed *wsconv.Talk
	sig    func(*wsconv.Talk) string
}

func socketTalk(ctx context.Context, env *engine.Env, ep facts.WebSocketEndpoint, cookie string) *wsconv.Talk {
	return wsconv.Converse(ctx, env.HTTP, ep.URL, wsconv.Options{Kind: ep.Kind, Protocols: ep.Protocols,
		Origin: env.Target.Scheme + "://" + env.Target.Host, Cookie: cookie, Host: env.Target.Host, Quiet: wsQuiet, Listen: wsListen})
}

// socketBaselines returns, before signing out, the site's sockets (those
// http.websocket opened) that depend on the session's cookies.
func socketBaselines(ctx context.Context, env *engine.Env, in *signedIn) []socketBase {
	if in.session == nil || in.session.Cookie == "" {
		return nil
	}
	var out []socketBase
	for _, ep := range engine.Slice(env.KB, facts.WebSockets) {
		if len(out) == maxSignOutWSs || ctx.Err() != nil {
			break
		}
		a := socketTalk(ctx, env, ep, in.session.Cookie)
		if !a.Open() || a.Refused() {
			continue
		}
		sig := (*wsconv.Talk).Signature
		if b := socketTalk(ctx, env, ep, in.session.Cookie); b.Signature() != a.Signature() {
			if b.Coarse() != a.Coarse() {
				continue
			}
			sig = (*wsconv.Talk).Coarse
		}
		if none := socketTalk(ctx, env, ep, ""); none.Open() && !none.Refused() && sig(none) == sig(a) {
			env.Log.Debug("a socket answers the same without the session's cookies; not tested after signing out", "url", ep.URL)
			continue // the same without cookies: the session isn't what it goes by
		}
		env.Log.Debug("a socket goes by the session; tested after signing out", "url", ep.URL)
		out = append(out, socketBase{ep: ep, signed: a, sig: sig})
	}
	return out
}

// testSocketsAfterSignOut opens each socket again with the session signing
// out ended (the site's pages refuse it now), and reports one that answers
// it as it did before: the socket checks the cookie's form, not the
// session behind it, and a stolen or left-behind cookie keeps working on it.
func testSocketsAfterSignOut(ctx context.Context, env *engine.Env, socks []socketBase, in *signedIn, control string) {
	for _, s := range socks {
		if ctx.Err() != nil {
			return
		}
		t := socketTalk(ctx, env, s.ep, in.session.Cookie)
		if !t.Open() || t.Refused() || s.sig(t) != s.sig(s.signed) {
			env.Log.Debug("a socket refuses the session after signing out", "url", s.ep.URL)
			continue
		}
		env.Emit(finding.Finding{RuleID: ruleWSAfterSignOut, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: s.ep.URL.String()},
			Evidence: finding.Evidence{Data: map[string]string{"signed_out_with": control,
				"how": "after signing out (" + control + "), the site's pages refuse the session, and the WebSocket still " +
					"answers it as it did signed in"}}})
	}
}
