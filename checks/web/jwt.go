package web

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"hash"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JWT{}) }

const (
	ruleJWTNone       = "http.jwt.alg-none"
	ruleJWTWeakSecret = "http.jwt.weak-secret" //nolint:gosec // a rule ID, not a credential
	ruleJWTLongLived  = "http.jwt.long-lived"
	ruleJWTNoExpiry   = "http.jwt.no-expiry"
)

//go:embed jwt-secrets.txt
var jwtSecretList []byte

// jwtSecretsWallarm is wallarm/jwt-secrets (MIT; THIRD_PARTY.md): about
// 100,000 secrets found in public code and documentation, refreshed by
// scripts/update-jwt-secrets.sh.
//
//go:embed jwt-secrets-wallarm.txt.gz
var jwtSecretsWallarm []byte

// maxCrackedTokens bounds the HMAC tokens tried against the secrets in a
// scan (each takes about 40 ms).
const maxCrackedTokens = 50

// jwtSecrets are the HMAC secrets tried: the empty secret, yawast's own
// list (common defaults from tutorials and templates), then wallarm's,
// without repeats. Read when a scan first meets an HMAC token, not on
// every run.
var jwtSecrets = sync.OnceValue(func() []string {
	out := []string{""}
	seen := map[string]bool{"": true}
	add := func(r io.Reader, comments bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			l := strings.TrimRight(sc.Text(), "\r")
			if l == "" || seen[l] || (comments && strings.HasPrefix(l, "#")) {
				continue
			}
			seen[l] = true
			out = append(out, l)
		}
	}
	add(bytes.NewReader(jwtSecretList), true)
	if zr, err := gzip.NewReader(bytes.NewReader(jwtSecretsWallarm)); err == nil {
		add(zr, false)
	}
	return out
})

var jwtPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`)

// JWT examines the JSON Web Tokens the site issues or uses: in its cookies,
// its JSON responses, and the headers of the API requests its pages make
// (captured when rendering). Tokens in pages and scripts generally are not
// examined: libraries and documentation carry sample tokens. It reports
// unsigned tokens (alg "none"), HMAC tokens signed with a common secret (the
// secrets are tried offline), and tokens without an expiry.
type JWT struct{}

func (JWT) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.jwt",
		Name: "JSON Web Tokens",
		Description: "Examines the JWTs the site issues (cookies, JSON responses, API request headers) for alg " +
			"\"none\", HMAC secrets from a list of common ones (tried offline), and a missing expiry.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"auth", "jwt"},
		Rules:         []string{ruleJWTNone, ruleJWTWeakSecret, ruleJWTNoExpiry, ruleJWTLongLived},
	}
}

type jwtToken struct {
	raw    string
	source string // where it was found, e.g. "cookie session"
	ex     *httpx.Exchange
	url    string
}

func (JWT) Run(ctx context.Context, env *engine.Env) error {
	var tokens []jwtToken
	seen := map[string]bool{}
	add := func(raw, source string, ex *httpx.Exchange, u string) {
		if !seen[raw] {
			seen[raw] = true
			tokens = append(tokens, jwtToken{raw: raw, source: source, ex: ex, url: u})
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		for _, c := range ex.Response.Cookies() {
			for _, t := range jwtPattern.FindAllString(c.Value, -1) {
				add(t, "cookie "+c.Name, ex, ex.Request.URL.String())
			}
		}
		if strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") {
			for _, t := range jwtPattern.FindAllString(string(ex.Body), 10) {
				add(t, "JSON response", ex, ex.Request.URL.String())
			}
		}
	}
	// API requests before static files, so a token a single-page app sends
	// with every request is reported where it's used.
	reqs := slices.Clone(engine.Slice(env.KB, facts.APIRequests))
	sort.SliceStable(reqs, func(i, j int) bool { return !hasExt(reqs[i].URL) && hasExt(reqs[j].URL) })
	for _, r := range reqs {
		names := make([]string, 0, len(r.Headers))
		for k := range r.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			for _, t := range jwtPattern.FindAllString(r.Headers[k], -1) {
				add(t, "request header "+http.CanonicalHeaderKey(k), nil, r.URL)
			}
		}
	}

	reported := map[string]bool{}
	cracked := 0
	for _, t := range tokens {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, claims, sig, ok := parseJWT(t.raw)
		if !ok {
			continue
		}
		alg, _ := header["alg"].(string)
		emit := func(rule string, data map[string]string) {
			if reported[rule+"|"+t.source] {
				return
			}
			reported[rule+"|"+t.source] = true
			data["source"], data["alg"], data["claims"] = t.source, alg, claimNames(claims)
			ev := finding.Evidence{Highlight: t.raw[:min(24, len(t.raw))] + "...", Data: data}
			if t.ex != nil {
				ev.Request = t.ex.Evidence().Request
			}
			env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: t.url}, Key: t.source, Evidence: ev})
		}
		switch {
		case strings.EqualFold(alg, "none"):
			emit(ruleJWTNone, map[string]string{})
		case strings.HasPrefix(alg, "HS") && cracked < maxCrackedTokens:
			cracked++
			if secret, found := crackHMAC(t.raw, alg, sig); found {
				shown := secret
				if shown == "" {
					shown = "(empty)"
				}
				emit(ruleJWTWeakSecret, map[string]string{"secret": shown})
			}
		}
		if _, ok := claims["exp"]; !ok {
			emit(ruleJWTNoExpiry, map[string]string{})
		} else if life, ok := tokenLifetime(claims); ok && life > maxTokenLifetime {
			emit(ruleJWTLongLived, map[string]string{"lifetime": life.Round(time.Hour).String()})
		}
	}
	return nil
}

// parseJWT decodes a token's header and claims, and its signature.
func parseJWT(raw string) (header, claims map[string]any, sig []byte, ok bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, nil, nil, false
	}
	dec := base64.RawURLEncoding
	h, err1 := dec.DecodeString(parts[0])
	c, err2 := dec.DecodeString(parts[1])
	s, err3 := dec.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return nil, nil, nil, false
	}
	return header, claims, s, true
}

// crackHMAC tries the common secrets against an HS256/384/512 token.
func crackHMAC(raw, alg string, sig []byte) (string, bool) {
	var newHash func() hash.Hash
	switch alg {
	case "HS256":
		newHash = sha256.New
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	default:
		return "", false
	}
	signed := []byte(raw[:strings.LastIndexByte(raw, '.')])
	for _, secret := range jwtSecrets() {
		m := hmac.New(newHash, []byte(secret))
		m.Write(signed)
		if hmac.Equal(m.Sum(nil), sig) {
			return secret, true
		}
	}
	return "", false
}

// claimNames lists a token's claim names (not their values, which may be
// personal data).
func claimNames(claims map[string]any) string {
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// maxTokenLifetime is the longest lifetime (exp - iat) not reported.
const maxTokenLifetime = 30 * 24 * time.Hour

// tokenLifetime is exp - iat, when both are numbers.
func tokenLifetime(claims map[string]any) (time.Duration, bool) {
	exp, ok1 := claims["exp"].(float64)
	iat, ok2 := claims["iat"].(float64)
	if !ok1 || !ok2 || exp <= iat {
		return 0, false
	}
	return time.Duration(exp-iat) * time.Second, true
}
