package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(APIAccess{}) }

const (
	ruleAPIUnauthenticated = "auth.api.unauthenticated"
	ruleAPIFakeCredential  = "auth.api.fake-credential" //nolint:gosec // a rule ID, not a credential
	ruleAPISpecMismatch    = "http.api.spec-security-mismatch"
)

// maxAPITargets bounds the API requests tested.
const maxAPITargets = 40

// credentialHeaders name headers that carry an API's credential, besides
// Authorization.
var credentialHeaders = regexp.MustCompile(`(?i)^(x-)?(api-?key|auth-?token|access-?token|apikey|token|session-?token)$`)

// APIAccess finds API operations that answer without the credentials they
// need, or with made-up ones. It takes the GET operations an OpenAPI
// document says need credentials (its security requirement), and the GET
// requests the app's own scripts made with a credential (an Authorization
// header or an API key) that were answered, and sends each:
//
//   - as the scan does (its credentials), twice, to learn the answer;
//   - with no credentials at all;
//   - with a made-up credential of the same kind: a random bearer token,
//     API key, or Basic pair, where the document (or the request) used one.
//
// Answered without credentials as with them is auth.api.unauthenticated
// where something says the data is private: the answer shows the scan's
// account, or most of the document's other operations that need
// credentials (three in four, two at least) refuse a caller without them,
// and this one alone forgot to. A document saying credentials are needed,
// alone, is http.api.spec-security-mismatch: descriptions often put a
// security requirement on every operation, public ones too (Gitea's
// license and template lists). Refused without
// credentials and answered with the made-up one is
// auth.api.fake-credential: the API tells a missing credential from a
// present one, and never checks it. Only GET requests are sent.
type APIAccess struct{}

func (APIAccess) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.api-access",
		Name: "API calls without credentials, or with made-up ones",
		Description: "Sends the GET operations an OpenAPI document says need credentials, and the API requests the app's " +
			"scripts made with a token or key, without credentials and with a made-up token or key: answered as with the " +
			"scan's credentials is missing authentication; refused without and answered with a made-up one is a " +
			"credential never checked.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "api"},
		Rules:         []string{ruleAPIUnauthenticated, ruleAPIFakeCredential, ruleAPISpecMismatch},
	}
}

// apiTarget is one API request to test.
type apiTarget struct {
	u        *url.URL
	header   http.Header // headers to send besides the credential (an API's Accept)
	cred     http.Header // the credential the request was seen with (a script's), or nil: the scan's own
	schemes  []apidesc.Scheme
	required bool   // the document says credentials are needed
	opID     string // the document's operation ID
	source   string // what it came from, for the evidence
}

func (APIAccess) Run(ctx context.Context, env *engine.Env) error {
	targets := apiTargets(env)
	env.Log.Debug("API requests to test without credentials", "count", len(targets))
	var open []openAnswer
	refusedN, documented := 0, 0
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		o, wasRefused := testAPITarget(ctx, env, t)
		if t.required {
			documented++
			if wasRefused {
				refusedN++
			}
		}
		if o != nil {
			open = append(open, *o)
		}
	}
	// The documented operations answered without credentials: a bug where
	// the others refuse, a description that over-claims where they don't.
	othersRefuse := func() bool { return refusedN >= 2 && refusedN*4 >= (documented-1)*3 }
	for _, o := range open {
		ev := o.anon.Evidence()
		switch {
		case o.account:
			ev.Data = map[string]string{"source": o.t.source,
				"how": "without credentials, the API answered as it does with the scan's, with the scan's account in the answer"}
		case o.t.required && o.base != nil && othersRefuse() && !publicish.MatchString(o.t.u.Path+" "+o.t.opID):
			ev.Data = map[string]string{"source": o.t.source, "others_refused": strconv.Itoa(refusedN) + " of " + strconv.Itoa(documented-1),
				"how": "the API description says this operation needs credentials, and " + strconv.Itoa(refusedN) + " of the other " +
					strconv.Itoa(documented-1) + " that do refuse a caller without them; this one answered as it does with the scan's"}
		case o.t.required:
			ev.Data = map[string]string{"source": o.t.source,
				"how": "the API description says this operation needs credentials; without any, it answered " +
					http.StatusText(o.anon.Response.StatusCode) + " with data. Public by design, the description is wrong; otherwise, the API is"}
			env.Emit(finding.Finding{RuleID: ruleAPISpecMismatch, Confidence: finding.ConfidenceFirm, Location: o.loc, Evidence: ev})
			continue
		default:
			continue
		}
		env.Emit(finding.Finding{RuleID: ruleAPIUnauthenticated, Confidence: finding.ConfidenceFirm, Location: o.loc, Evidence: ev})
	}
	return nil
}

// openAnswer is a request answered without credentials.
type openAnswer struct {
	t       apiTarget
	anon    *httpx.Exchange
	base    *httpx.Exchange // the answer with credentials, if any
	account bool            // the answer shows the scan's account
	loc     finding.Location
}

// apiTargets returns the requests to test: the document's first, then the
// scripts', by URL, at most maxAPITargets.
func apiTargets(env *engine.Env) []apiTarget {
	seen := map[string]bool{}
	var out []apiTarget
	add := func(t apiTarget) {
		k := t.u.String()
		if seen[k] || len(out) >= maxAPITargets || !facts.UnderTarget(env, t.u) {
			return
		}
		seen[k] = true
		out = append(out, t)
	}
	for _, op := range engine.Slice(env.KB, facts.APIOperations) {
		if op.Method == http.MethodGet && op.Auth.Required && op.URL != nil {
			add(apiTarget{u: op.URL, header: http.Header{"Accept": {"application/json"}}, schemes: op.Auth.Schemes,
				required: true, opID: op.ID, source: "OpenAPI " + op.ID})
		}
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method != http.MethodGet || r.Status < 200 || r.Status > 299 {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		h, cred := http.Header{}, http.Header{}
		for k, v := range r.Headers {
			switch {
			case strings.EqualFold(k, "Authorization") || credentialHeaders.MatchString(k):
				cred.Set(k, v)
			case strings.EqualFold(k, "Accept") || strings.HasPrefix(strings.ToLower(k), "x-") && !strings.EqualFold(k, "x-requested-with"):
				h.Set(k, v)
			}
		}
		if len(cred) == 0 {
			continue // a cookie session: auth.anonymous-access's
		}
		add(apiTarget{u: u, header: h, cred: cred, source: "requested by " + r.Page})
	}
	return out
}

// publicish names operations public by nature, whatever a description
// says: health and status, versions, documentation, and reference lists.
var publicish = regexp.MustCompile(`(?i)(^|[/._ -])(status|health|healthz|ready|readyz|live|livez|ping|version|versions|info|about|` +
	`docs?|openapi|swagger|spec|schema|public|templates?|licen[cs]es?|countries|currencies|languages|locales|timezones|time|` +
	`config|settings|features|metadata|well-known)([/._ -]|$)`)

// authRefused are what an API says, with a 2xx, when it won't answer.
var authRefused = regexp.MustCompile(`(?i)unauthori[sz]ed|unauthenticated|not authenticated|forbidden|not authori[sz]ed|access denied|` +
	`invalid (api )?(token|key|credentials)|missing (api )?(token|key|credentials)|login required|authentication required|please (log|sign) in`)

// apiRefused reports an answer that turns the caller away.
func apiRefused(ex *httpx.Exchange) bool {
	s := ex.Response.StatusCode
	return s == http.StatusUnauthorized || s == http.StatusForbidden ||
		s >= 300 && s < 400 || s >= 200 && s < 300 && authRefused.Match(ex.Body[:min(len(ex.Body), 512)])
}

// served reports an answer with something in it: 2xx, not a refusal, and
// more than an empty document.
func served(ex *httpx.Exchange) bool {
	b := bytes.TrimSpace(ex.Body)
	return ex.Response.StatusCode >= 200 && ex.Response.StatusCode < 300 && !apiRefused(ex) && len(b) > 2 &&
		!bytes.Equal(b, []byte("{}")) && !bytes.Equal(b, []byte("[]")) && !bytes.Equal(b, []byte("null"))
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fakeCredential returns t's request made with a made-up credential of
// the kind it uses, and what was made up; nil if there's no kind to copy.
func fakeCredential(t apiTarget) (http.Header, *url.URL, string) {
	h, u := http.Header{}, *t.u
	for k, vs := range t.cred {
		v := vs[0]
		switch {
		case strings.EqualFold(k, "Authorization"):
			scheme, _, _ := strings.Cut(v, " ")
			if strings.EqualFold(scheme, "Basic") {
				h.Set(k, "Basic "+base64.StdEncoding.EncodeToString([]byte(randomHex(6)+":"+randomHex(8))))
			} else {
				h.Set(k, scheme+" "+randomHex(max(16, len(v)/2)))
			}
		default:
			h.Set(k, randomHex(max(8, len(v)/2)))
		}
	}
	if len(h) > 0 {
		return h, &u, "a made-up value in " + strings.Join(headerNames(h), ", ")
	}
	for _, s := range t.schemes {
		switch {
		case s.Type == "http" && s.Scheme == "basic":
			h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(randomHex(6)+":"+randomHex(8))))
			return h, &u, "made-up HTTP Basic credentials"
		case s.Type == "http" || s.Type == "oauth2" || s.Type == "openIdConnect":
			h.Set("Authorization", "Bearer "+randomHex(20))
			return h, &u, "a made-up bearer token"
		case s.Type == "apiKey" && s.In == "header" && s.Param != "":
			h.Set(s.Param, randomHex(16))
			return h, &u, "a made-up API key in " + s.Param
		case s.Type == "apiKey" && s.In == "query" && s.Param != "":
			q := u.Query()
			q.Set(s.Param, randomHex(16))
			u.RawQuery = q.Encode()
			return h, &u, "a made-up API key in the " + s.Param + " parameter"
		case s.Type == "apiKey" && s.In == "cookie" && s.Param != "":
			h.Set("Cookie", s.Param+"="+randomHex(16))
			return h, &u, "a made-up API key in the " + s.Param + " cookie"
		}
	}
	return nil, nil, ""
}

func headerNames(h http.Header) []string {
	var out []string
	for k := range h {
		out = append(out, k)
	}
	return out
}

// send sends GET u with header, and cred (nil: the scan's own
// credentials; empty: none at all).
func (t apiTarget) send(ctx context.Context, env *engine.Env, u *url.URL, cred http.Header) (*httpx.Exchange, error) {
	if cred != nil {
		ctx = httpx.Anonymous(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range t.header {
		req.Header[k] = vs
	}
	for k, vs := range cred {
		req.Header[k] = vs
	}
	return env.HTTP.Do(req)
}

// testAPITarget sends t with credentials, without, and with made-up ones;
// it reports a made-up credential taken, and returns an answer without
// credentials as with them (for Run to judge), and whether one without
// was refused.
func testAPITarget(ctx context.Context, env *engine.Env, t apiTarget) (*openAnswer, bool) {
	// The answer with credentials: the request's own, or the scan's.
	with := t.cred
	signedIn := false
	if with == nil {
		_, signedIn = engine.Get(env.KB, facts.Session)
	}
	var cmp *inject.Comparer
	var base *httpx.Exchange
	if with != nil || signedIn {
		a, err1 := t.send(ctx, env, t.u, with)
		b, err2 := t.send(ctx, env, t.u, with)
		switch {
		case err1 != nil || err2 != nil:
			return nil, false
		case served(a):
			cmp, base = inject.NewComparer(a, b), a
		case t.cred != nil:
			return nil, false // the app's own request, not answered now: nothing to go by
		}
		// The scan's credentials don't open a documented operation (it needs
		// a key the scan wasn't given): tested without an answer to compare.
	}
	anon, err := t.send(ctx, env, t.u, http.Header{})
	if err != nil {
		return nil, false
	}
	loc := finding.Location{URL: t.u.String(), Method: http.MethodGet}
	if served(anon) && (base == nil || cmp.Same(anon, base)) {
		account := base != nil && showsAccount(env, anon.Body)
		if t.required || account {
			return &openAnswer{t: t, anon: anon, base: base, account: account, loc: loc}, false
		}
	}
	if !apiRefused(anon) {
		return nil, false
	}
	cred, u, what := fakeCredential(t)
	if cred == nil {
		return nil, true
	}
	fake, err := t.send(ctx, env, u, cred)
	if err != nil || !served(fake) || base != nil && !cmp.Same(fake, base) {
		return nil, true
	}
	ev := fake.Evidence()
	ev.Data = map[string]string{"source": t.source, "credential": what, "without": http.StatusText(anon.Response.StatusCode),
		"how": "without credentials the API refused the request (" + http.StatusText(anon.Response.StatusCode) + "); with " + what +
			" it answered " + http.StatusText(fake.Response.StatusCode) + " with data: the credential is never checked"}
	env.Emit(finding.Finding{RuleID: ruleAPIFakeCredential, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev})
	return nil, true
}

// showsAccount reports a body naming the scan's account: its email address
// (a username alone is often public).
func showsAccount(env *engine.Env, body []byte) bool {
	acct := env.Settings.Auth.Primary()
	if acct == nil {
		return false
	}
	e := acct.EmailOf()
	return e != "" && bytes.Contains(bytes.ToLower(body), []byte(strings.ToLower(e)))
}
