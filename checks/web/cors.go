package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CORS{}) }

const (
	ruleCORSWildcard  = "http.cors.wildcard"
	ruleCORSReflected = "http.cors.origin-reflected"
)

// maxCORSPages bounds how many pages are probed with foreign origins.
const maxCORSPages = 50

// CORS checks cross-origin resource sharing policy. Wildcard origins are
// found passively; for reflection, each collected page is requested with a
// random foreign Origin (and with "null"), which is only reported when the
// response allows credentials: without them, a reflected origin exposes no
// more than a wildcard.
type CORS struct{}

func (CORS) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cors",
		Name: "CORS policy",
		Description: "Reports Access-Control-Allow-Origin: * and probes pages with a foreign Origin to find " +
			"origins reflected together with Access-Control-Allow-Credentials.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"cors", "headers"},
		Rules:         []string{ruleCORSWildcard, ruleCORSReflected},
	}
}

func (CORS) Run(ctx context.Context, env *engine.Env) error {
	probed := 0
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := ex.Request.URL
		key := u.Scheme + "://" + u.Host + u.Path
		if seen[key] || ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 {
			continue
		}
		seen[key] = true

		if strings.TrimSpace(ex.Response.Header.Get("Access-Control-Allow-Origin")) == "*" {
			emitHeader(env, ex, ruleCORSWildcard, "", "Access-Control-Allow-Origin: *", nil)
		}
		if probed >= maxCORSPages {
			continue
		}
		probed++
		for _, origin := range []string{"https://" + inject.Token(10) + ".example.net", "null"} {
			if r := probeOrigin(ctx, env, ex.Request.URL.String(), origin); r != nil {
				ev := r.Evidence()
				ev.Payload = "Origin: " + origin
				ev.Highlight = "Access-Control-Allow-Origin: " + origin
				ev.Data = map[string]string{"origin": origin, "credentials": "true"}
				env.Emit(finding.Finding{
					RuleID: ruleCORSReflected, Confidence: finding.ConfidenceCertain,
					Location: location(ex), Evidence: ev,
				})
				break
			}
		}
	}
	return nil
}

func probeOrigin(ctx context.Context, env *engine.Env, rawURL, origin string) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", origin)
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	h := ex.Response.Header
	creds, _ := strconv.ParseBool(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")))
	if strings.TrimSpace(h.Get("Access-Control-Allow-Origin")) == origin && creds && !wpREST(h) {
		return ex
	}
	return nil
}

// wpREST recognizes WordPress's REST API, which reflects every origin with
// credentials by design: it treats a request signed in by cookie alone as
// signed out unless it carries the X-WP-Nonce a page of the site's own
// gives, which another origin can't read. So a foreign origin reads only
// what anyone can.
func wpREST(h http.Header) bool {
	for _, v := range h.Values("Access-Control-Allow-Headers") {
		for _, name := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(name), "X-WP-Nonce") {
				return true
			}
		}
	}
	return false
}
