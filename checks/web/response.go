package web

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
)

func init() { engine.Register(Response{}) }

const (
	ruleDuplicate      = "http.headers.duplicate"
	ruleCTMissing      = "http.headers.content-type.missing"
	ruleCharsetMissing = "http.headers.content-type.charset-missing"
	ruleCookieCache    = "http.headers.cache-control.cookie-cacheable"
)

// singletonHeaders may appear only once; conflicting copies are resolved
// differently by browsers, proxies, and servers.
var singletonHeaders = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Disposition", "Location",
	"Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
	"Referrer-Policy", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
	"Expires", "ETag", "Last-Modified",
}

var metaCharset = regexp.MustCompile(`(?i)<meta[^>]+charset\s*=`)

// Response checks response framing: conflicting duplicate headers, missing
// Content-Type or charset, and session cookies set on cacheable responses.
type Response struct{}

func (Response) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.response",
		Name: "Response framing",
		Description: "Checks for conflicting duplicate headers, missing Content-Type or charset, and cookies " +
			"set on responses that shared caches may store.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"headers"},
		Rules:         []string{ruleDuplicate, ruleCTMissing, ruleCharsetMissing, ruleCookieCache},
	}
}

func (Response) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		h, status := ex.Response.Header, ex.Response.StatusCode
		path := ex.Request.URL.Path

		for _, name := range singletonHeaders {
			vals := h.Values(name)
			if len(vals) < 2 || len(slices.Compact(slices.Sorted(slices.Values(vals)))) < 2 {
				continue
			}
			if k := ruleDuplicate + "|" + path + "|" + name; !seen[k] {
				seen[k] = true
				emitHeader(env, ex, ruleDuplicate, name, name+": "+strings.Join(vals, " | "),
					map[string]string{"header": name, "values": strings.Join(vals, " | ")})
			}
		}

		hasBody := len(ex.Body) > 0 && status != http.StatusNoContent && status != http.StatusNotModified
		ct, ctSet := h["Content-Type"]
		switch {
		case hasBody && (!ctSet || len(ct) == 0 || strings.TrimSpace(ct[0]) == ""):
			emitHeader(env, ex, ruleCTMissing, "", "", nil)
		case hasBody && strings.HasPrefix(strings.ToLower(ct[0]), "text/html") &&
			!strings.Contains(strings.ToLower(ct[0]), "charset=") &&
			!metaCharset.Match(ex.Body[:min(len(ex.Body), 1024)]):
			emitHeader(env, ex, ruleCharsetMissing, "", "Content-Type: "+ct[0], nil)
		}

		if len(h.Values("Set-Cookie")) > 0 && status < 400 {
			cc := strings.ToLower(strings.Join(h.Values("Cache-Control"), ","))
			private := strings.Contains(cc, "no-store") || strings.Contains(cc, "private") ||
				(strings.Contains(cc, "no-cache") && !strings.Contains(cc, "public"))
			if !private {
				reason := "missing"
				if strings.Contains(cc, "public") {
					reason = "public"
				} else if cc != "" {
					reason = "cacheable"
				}
				emitHeader(env, ex, ruleCookieCache, "", "Cache-Control: "+strings.Join(h.Values("Cache-Control"), ", "),
					map[string]string{"cache_control": strings.Join(h.Values("Cache-Control"), ", "), "reason": reason})
			}
		}
	}
	return nil
}
