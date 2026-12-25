package web

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JWTForgery{}) }

const (
	ruleJWTUnverified  = "http.jwt.signature-not-verified"
	ruleJWTNoneOK      = "http.jwt.none-accepted"
	ruleJWTEmbeddedKey = "http.jwt.embedded-key-accepted"
	ruleJWTKidPath     = "http.jwt.kid-path-traversal"
	ruleJWTKeyURL      = "http.jwt.key-url-fetched"
	ruleJWTExpiredOK   = "http.jwt.expired-accepted"
)

// Bounds on the work per scan.
const (
	maxForgeTokens    = 3  // distinct tokens tested
	maxForgeEndpoints = 10 // endpoints per token where the token decides the response
	maxForgeTries     = 40 // endpoints per token tried to find them
)

// JWTForgery sends altered JSON Web Tokens where the site's own requests
// carried one (in a header, such as Authorization, or a cookie), and
// reports the alterations the server accepts: a token whose signature is
// wrong, an unsigned token (alg "none"), one signed with a key embedded in
// its own header (jwk), and one signed with an empty key that its kid
// header points at /dev/null. With --oob, it also sends tokens whose jku
// (a JWK Set) or x5u (an X.509 chain) header names a URL on an
// out-of-band host, signed with a key of ours, and reports the server
// fetching it (looking it up only: firm): it takes its keys from where the
// token says, so a key set an attacker serves there signs any token. The
// out-of-band server serves no keys, so none of these tokens is accepted;
// each token is tried once. Only endpoints where the token matters are
// used: the response with the real token must be stable, and differ from
// the response with a malformed one. A forged token is accepted when its
// response matches the real token's. Claims are never changed: a forged
// token is the same user, so nothing is done as anyone else.
type JWTForgery struct{}

func (JWTForgery) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.jwt.forgery",
		Name: "JWT verification",
		Description: "Replays requests that carry a JWT with altered tokens (a wrong signature, alg \"none\", a key " +
			"embedded in the header, a kid pointing at /dev/null) and reports the ones the server accepts; with --oob, " +
			"jku and x5u headers naming an out-of-band URL, reported when the server fetches it; and sends the site's own " +
			"token again once its exp has passed, when that is within a few minutes.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "jwt"},
		Rules:         []string{ruleJWTUnverified, ruleJWTNoneOK, ruleJWTEmbeddedKey, ruleJWTKidPath, ruleJWTKeyURL, ruleJWTExpiredOK},
	}
}

// carried is a request that carried a token.
type carried struct {
	method, url string
	header      http.Header
}

// tokenUse is a token and the requests that carried it.
type tokenUse struct {
	token string
	where string // the header it was in ("Cookie session" for a cookie)
	reqs  []carried
}

func (JWTForgery) Run(ctx context.Context, env *engine.Env) error {
	uses := collectTokenUses(env)
	reported := map[string]bool{}
	var expiring []expiringUse
	for _, u := range uses[:min(len(uses), maxForgeTokens)] {
		f := newForger(u.token)
		if f == nil {
			continue
		}
		var mattering []signedInReq
		// API endpoints first: a single-page app sends its token with every
		// request, its static files' too, where the token decides nothing.
		reqs := slices.Clone(u.reqs)
		sort.SliceStable(reqs, func(i, j int) bool { return !hasExt(reqs[i].url) && hasExt(reqs[j].url) })
		mattered := 0
		for _, req := range reqs[:min(len(reqs), maxForgeTries)] {
			if err := ctx.Err(); err != nil {
				return err
			}
			if mattered >= maxForgeEndpoints {
				break
			}
			if ok, withToken := testEndpoint(ctx, env, u, req, f, reported); ok {
				mattered++
				mattering = append(mattering, signedInReq{req, withToken})
			}
		}
		// Only a token still valid when its responses were taken: those are
		// the signed-in ones to compare with.
		if exp, ok := tokenExp(u.token); ok && len(mattering) > 0 && exp.After(time.Now()) {
			expiring = append(expiring, expiringUse{u: u, exp: exp, reqs: mattering[:min(len(mattering), 3)]})
		}
	}
	replayExpired(ctx, env, expiring, reported)
	return nil
}

// expiryGrace is how long after its exp a token is replayed: past the
// clock skew servers allow, and the scan's clock's own error (shorter in
// tests).
var expiryGrace = 2 * time.Minute

// maxExpiryWait is the longest the check waits for a token to expire.
const maxExpiryWait = 4 * time.Minute

// expiringUse is a token with an expiry, and requests whose response it
// decided.
type expiringUse struct {
	u    *tokenUse
	exp  time.Time
	reqs []signedInReq
}

// signedInReq is a request and its two responses with the real token.
type signedInReq struct {
	req  carried
	real []*httpx.Exchange
}

// tokenExp reads a JWT's exp claim.
func tokenExp(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp == "" {
		return time.Time{}, false
	}
	sec, err := claims.Exp.Float64()
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0), true
}

// replayExpired sends the site's own tokens again once their exp has
// passed (by expiryGrace), where that is now or within maxExpiryWait: a
// response that is still the signed-in one, and not the malformed token's,
// means the server doesn't enforce the expiry (ASVS V9.2.1). Nothing is
// forged: the token is the site's, unchanged.
func replayExpired(ctx context.Context, env *engine.Env, uses []expiringUse, reported map[string]bool) {
	for _, e := range uses {
		if reported[ruleJWTExpiredOK+"|"+e.u.where] {
			continue
		}
		wait := time.Until(e.exp.Add(expiryGrace))
		if wait > maxExpiryWait {
			continue
		}
		if wait > 0 {
			env.Log.Debug("jwt: waiting for a token to expire", "in", e.u.where, "wait", wait.Round(time.Second))
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		for _, sr := range e.reqs {
			req := sr.req
			// The same response as the token got before it expired, and not
			// the malformed token's: an "expired" error differs from both.
			x1, err1 := send(ctx, env, e.u, req, e.u.token)
			bad, err2 := send(ctx, env, e.u, req, malformed)
			if err1 != nil || err2 != nil {
				continue
			}
			cmp := inject.NewComparer(sr.real[0], sr.real[1], e.u.token)
			if !cmp.Same(x1, sr.real[0]) || cmp.Same(x1, bad) {
				continue
			}
			reported[ruleJWTExpiredOK+"|"+e.u.where] = true
			ev := x1.Evidence()
			ev.Label = "Expired token"
			ev.Data = map[string]string{"token_in": e.u.where, "exp": e.exp.UTC().Format(time.RFC3339),
				"sent_at": time.Now().UTC().Format(time.RFC3339),
				"how": "the site's own token, sent again " + time.Since(e.exp).Round(time.Second).String() +
					" after its exp, got the same response as before it expired, not a malformed token's: the expiry isn't enforced"}
			ev.Related = []finding.Exchange{sr.real[0].Exchange("Before it expired"), bad.Exchange("Malformed token")}
			env.Emit(finding.Finding{RuleID: ruleJWTExpiredOK, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: req.url, Method: req.method}, Key: e.u.where, Evidence: ev})
			break
		}
	}
}

// collectTokenUses finds the JWTs the site's GET requests carried, in
// headers and cookies, with one request per path.
func collectTokenUses(env *engine.Env) []*tokenUse {
	byToken := map[string]*tokenUse{}
	var order []string
	seenPath := map[string]bool{}
	// The session's token now: the one a page was fetched with may have
	// expired since.
	current := ""
	if s := env.HTTP.Session(); s != nil {
		current = jwtPattern.FindString(s.Headers.Get("Authorization"))
	}
	add := func(method, rawURL string, h http.Header) {
		if old := jwtPattern.FindString(h.Get("Authorization")); current != "" && old != "" && old != current {
			h = h.Clone()
			for _, vs := range h {
				for i, v := range vs {
					vs[i] = strings.ReplaceAll(v, old, current)
				}
			}
		}
		if method != http.MethodGet {
			return
		}
		if u, err := url.Parse(rawURL); err != nil || inject.HazardOf(method, u, inject.Signals{Header: h}).Found() {
			return // a script's GET that signs out or deletes is not replayed
		}
		for _, k := range slices.Sorted(maps.Keys(h)) {
			for _, v := range h[k] {
				for _, t := range jwtPattern.FindAllString(v, -1) {
					where := http.CanonicalHeaderKey(k)
					if strings.EqualFold(k, "Cookie") {
						for _, part := range strings.Split(v, ";") {
							if name, val, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.Contains(val, t) {
								where = "Cookie " + name
							}
						}
					}
					u := byToken[t]
					if u == nil {
						u = &tokenUse{token: t, where: where}
						byToken[t] = u
						order = append(order, t)
					}
					path := t + "|" + pathOf(rawURL)
					if !seenPath[path] {
						seenPath[path] = true
						u.reqs = append(u.reqs, carried{method: method, url: rawURL, header: h.Clone()})
					}
				}
			}
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		add(ex.Request.Method, ex.Request.URL.String(), ex.Request.Header)
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method == browser.MethodWebSocket {
			continue // replayed as an ordinary request, it says nothing
		}
		h := http.Header{}
		for k, v := range r.Headers {
			h.Set(k, v)
		}
		add(r.Method, r.URL, h)
	}
	out := make([]*tokenUse, 0, len(order))
	for _, t := range order {
		out = append(out, byToken[t])
	}
	return out
}

func pathOf(rawURL string) string {
	if i := strings.IndexAny(rawURL, "?#"); i >= 0 {
		return rawURL[:i]
	}
	return rawURL
}

// send replays req with the token replaced by token. Such requests carry
// altered credentials on purpose, so the session guard ignores them.
func send(ctx context.Context, env *engine.Env, u *tokenUse, req carried, token string) (*httpx.Exchange, error) {
	r, err := http.NewRequestWithContext(httpx.OwnAuthorization(httpx.Unwatched(ctx)), req.method, req.url, nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range req.header {
		if k == "Content-Length" || k == "Host" {
			continue
		}
		for _, v := range vs {
			r.Header.Add(k, strings.ReplaceAll(v, u.token, token))
		}
	}
	return env.HTTP.Do(r)
}

// malformed replaces the token to see the endpoint's response without it.
const malformed = "yawast-not-a-token"

// hasExt reports a URL whose path ends in a file's extension (a static
// file, most likely).
func hasExt(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && path.Ext(u.Path) != ""
}

// testEndpoint tries the forgeries on req; it reports whether the token
// decides the response there.
func testEndpoint(ctx context.Context, env *engine.Env, u *tokenUse, req carried, f *forger, reported map[string]bool) (bool, []*httpx.Exchange) {
	v1, err1 := send(ctx, env, u, req, u.token)
	v2, err2 := send(ctx, env, u, req, u.token)
	bad, err3 := send(ctx, env, u, req, malformed)
	if err1 != nil || err2 != nil || err3 != nil {
		return false, nil
	}
	cmp := inject.NewComparer(v1, v2, u.token)
	if !cmp.Same(v1, v2) || cmp.Same(v1, bad) {
		return false, nil // the token doesn't decide this response
	}
	withToken := []*httpx.Exchange{v1, v2}
	accepted := func(token string) (*httpx.Exchange, bool) {
		ex, err := send(ctx, env, u, req, token)
		if err != nil {
			return nil, false
		}
		if !cmp.Same(ex, v1, token) || cmp.Same(ex, bad, token) {
			return ex, false
		}
		// Once more without a token: a page that changed by itself since
		// gives the forged one's answer to that too.
		bad2, err := send(ctx, env, u, req, malformed)
		return ex, err == nil && !cmp.Same(ex, bad2, token)
	}
	emit := func(rule string, ex *httpx.Exchange, header string) {
		if reported[rule+"|"+u.where] {
			return
		}
		reported[rule+"|"+u.where] = true
		ev := ex.Evidence()
		ev.Label = "Forged token"
		ev.Payload = header
		ev.Data = map[string]string{"token_in": u.where, "forged_header": header,
			"how": "the forged token got the same response as the real one, and a different one from a malformed token"}
		ev.Related = []finding.Exchange{v1.Exchange("Real token"), bad.Exchange("Malformed token")}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: req.url, Method: req.method}, Key: u.where, Evidence: ev})
	}

	// A wrong signature that is accepted makes every other test moot.
	if t, h := f.wrongSignature(); t != "" {
		if ex, ok := accepted(t); ok {
			emit(ruleJWTUnverified, ex, h)
			return true, withToken
		}
	}
	for _, alg := range []string{"none", "None", "NONE", "nOnE"} {
		t, h := f.unsigned(alg)
		if ex, ok := accepted(t); ok {
			emit(ruleJWTNoneOK, ex, h)
			break
		}
	}
	if t, h := f.embeddedKey(); t != "" {
		if ex, ok := accepted(t); ok {
			emit(ruleJWTEmbeddedKey, ex, h)
		}
	}
	t, h := f.kidDevNull()
	if ex, ok := accepted(t); ok {
		emit(ruleJWTKidPath, ex, h)
	}
	if t, h := f.expired(); t != "" {
		if ex, ok := accepted(t); ok {
			emit(ruleJWTExpiredOK, ex, h)
		}
	}
	keyURLs(ctx, env, u, req, f, reported)
	return true, withToken
}

// expired is the token with its claims' exp an hour past (and iat before
// it), signed with its own HMAC secret, when that is a common one: a server
// that takes it doesn't check expiry. "" when the secret isn't known.
func (f *forger) expired() (string, string) {
	alg, _ := f.header["alg"].(string)
	if !f.cracked {
		f.cracked = true
		parts := strings.Split(f.token, ".")
		if sig, err := base64.RawURLEncoding.DecodeString(parts[2]); err == nil {
			f.secret, f.known = crackHMAC(f.token, alg, sig)
		}
	}
	if !f.known {
		return "", ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(f.claims)
	if err != nil {
		return "", ""
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil || claims == nil {
		return "", ""
	}
	now := time.Now()
	claims["exp"] = now.Add(-time.Hour).Unix()
	claims["iat"] = now.Add(-2 * time.Hour).Unix()
	if _, ok := claims["nbf"]; ok {
		claims["nbf"] = now.Add(-2 * time.Hour).Unix()
	}
	cb, _ := json.Marshal(claims)
	enc, h := f.encodeHeader(nil)
	signed := enc + "." + b64url(cb)
	newHash := map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New}[alg]
	if newHash == nil {
		return "", ""
	}
	m := hmac.New(newHash, []byte(f.secret))
	m.Write([]byte(signed))
	return signed + "." + b64url(m.Sum(nil)), h + `, claims with exp an hour past, signed with the token's common secret`
}

// keyURLs sends, once per token, tokens whose jku and x5u headers name a
// URL on an out-of-band host of their own (with --oob).
func keyURLs(ctx context.Context, env *engine.Env, u *tokenUse, req carried, f *forger, reported map[string]bool) {
	if env.Settings.OOB == nil || reported["key-url|"+u.token] {
		return
	}
	reported["key-url|"+u.token] = true
	for _, k := range []struct{ field, path string }{{"jku", "/.well-known/jwks.json"}, {"x5u", "/cert.pem"}} {
		sent := &inject.OOBProbe{}
		var header string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			ev := inject.OOBEvidence(sent, header, is, map[string]string{"token_in": u.where, "header": k.field,
				"how": "the server fetched the URL the token's " + k.field + " header named, to find the key to verify it with"})
			ev.Label = "Forged token"
			return finding.Finding{RuleID: ruleJWTKeyURL, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: req.url, Method: req.method}, Key: u.where + " " + k.field, Evidence: ev}, true
		})
		if !ok {
			return
		}
		t, h := f.keyURL(k.field, "http://"+host+k.path)
		if t == "" {
			return
		}
		header = h
		if ex, err := send(ctx, env, u, req, t); err == nil {
			sent.Sent(ex)
		}
	}
}

// forger builds altered versions of a token, with the same claims.
type forger struct {
	header map[string]any
	claims string // the encoded claims, as in the token
	sigLen int
	token  string
	// secret is the token's HMAC secret, when it is a common one (cracked
	// once, on first use); cracked says it was tried.
	secret  string
	known   bool // secret was found (it may be empty)
	cracked bool
}

func newForger(token string) *forger {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	f := &forger{claims: parts[1], token: token}
	if json.Unmarshal(h, &f.header) != nil {
		return nil
	}
	if sig, err := base64.RawURLEncoding.DecodeString(parts[2]); err == nil {
		f.sigLen = len(sig)
	}
	return f
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// encodeHeader encodes a header with the original's fields, changed by set
// (a nil value removes the field).
func (f *forger) encodeHeader(set map[string]any) (string, string) {
	h := map[string]any{}
	for k, v := range f.header {
		h[k] = v
	}
	for k, v := range set {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	b, _ := json.Marshal(h)
	return b64url(b), string(b)
}

// wrongSignature keeps the header and claims, with a random signature of
// the same length.
func (f *forger) wrongSignature() (string, string) {
	if f.sigLen == 0 {
		return "", ""
	}
	sig := make([]byte, f.sigLen)
	_, _ = rand.Read(sig)
	enc, h := f.encodeHeader(nil)
	return enc + "." + f.claims + "." + b64url(sig), h
}

func (f *forger) unsigned(alg string) (string, string) {
	enc, h := f.encodeHeader(map[string]any{"alg": alg})
	return enc + "." + f.claims + ".", h
}

// forgeKey is the RSA key embedded-key tokens are signed with, made once.
var forgeKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil
	}
	return k
})

// embeddedKey signs RS256 with a key of ours, put in the jwk header.
func (f *forger) embeddedKey() (string, string) {
	key := forgeKey()
	if key == nil {
		return "", ""
	}
	jwk := map[string]any{"kty": "RSA", "n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes())}
	enc, h := f.encodeHeader(map[string]any{"alg": "RS256", "jwk": jwk, "kid": nil, "jku": nil, "x5u": nil})
	sum := sha256.Sum256([]byte(enc + "." + f.claims))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", ""
	}
	return enc + "." + f.claims + "." + b64url(sig), h
}

// keyURL signs RS256 with a key of ours, its field header (jku or x5u)
// naming u, and the other key headers removed.
func (f *forger) keyURL(field, u string) (string, string) {
	key := forgeKey()
	if key == nil {
		return "", ""
	}
	set := map[string]any{"alg": "RS256", "jwk": nil, "jku": nil, "x5u": nil, "x5c": nil, "kid": "yawast-" + inject.Letters(8)}
	set[field] = u
	enc, h := f.encodeHeader(set)
	sum := sha256.Sum256([]byte(enc + "." + f.claims))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", ""
	}
	return enc + "." + f.claims + "." + b64url(sig), h
}

// kidDevNull signs HS256 with an empty key, with a kid that, used as a
// file path, reaches /dev/null (which reads as empty).
func (f *forger) kidDevNull() (string, string) {
	enc, h := f.encodeHeader(map[string]any{"alg": "HS256", "kid": "../../../../../../../../dev/null", "jwk": nil})
	m := hmac.New(sha256.New, nil)
	m.Write([]byte(enc + "." + f.claims))
	return enc + "." + f.claims + "." + b64url(m.Sum(nil)), h
}
