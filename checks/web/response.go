package web

import (
	"bytes"
	"context"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func init() { engine.Register(Response{}) }

const (
	ruleDuplicate      = "http.headers.duplicate"
	ruleCTMissing      = "http.headers.content-type.missing"
	ruleCharsetMissing = "http.headers.content-type.charset-missing"
	ruleCookieCache    = "http.headers.cache-control.cookie-cacheable"
	rulePersonalCache  = "http.headers.cache-control.personal-cacheable"
	rulePersonalServed = "http.cache.personal-served"
)

// maxPersonalListed bounds the pages a personal-cacheable finding lists.
const maxPersonalListed = 5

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
		Rules:         []string{ruleDuplicate, ruleCTMissing, ruleCharsetMissing, ruleCookieCache, rulePersonalCache, rulePersonalServed},
	}
}

// cookieCacheGroup is the pages setting the same cookies on cacheable
// responses, for the same reason.
type cookieCacheGroup struct {
	ex       *httpx.Exchange
	reason   string
	cookies  []string
	pages    int
	examples []string
}

func (Response) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	cookieCache := map[string]*cookieCacheGroup{}
	var cookieOrder []string
	// In a signed-in scan, pages that show the account's name are personal:
	// a cache that may store them (yawast-ng checked every response's
	// Cache-Control) can serve them to someone else.
	user := ""
	if _, signedIn := engine.Get(env.KB, facts.Session); signedIn && len(env.Settings.Auth.Primary().User()) >= 3 {
		user = env.Settings.Auth.Primary().User()
	}
	var personal []string
	var personalAt *httpx.Exchange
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

		// Scripts and stylesheets are the same for everyone: a name in one
		// ("admin" in OpenProject's bundle) is a word of its code.
		named := user != "" && !staticAsset(ex) && bytes.Contains(ex.Body, []byte(user))
		if named && status >= 200 && status < 300 {
			if cacheHit(h) && !seen[rulePersonalServed] {
				seen[rulePersonalServed] = true
				hit := cacheHeaders(h)
				emitHeader(env, ex, rulePersonalServed, "", hit, map[string]string{"cache": hit, "account": user})
			}
		}
		if named && status >= 200 && status < 300 && len(personal) < maxPersonalListed &&
			!privateCache(h) {
			personal = append(personal, ex.Request.URL.String())
			if personalAt == nil {
				personalAt = ex
			}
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
				// One finding for the cookies and the reason, not one a page
				// (NetBox sets its csrftoken on every page: 452 findings).
				var names []string
				for _, c := range ex.Response.Cookies() {
					names = append(names, c.Name)
				}
				sort.Strings(names)
				k := strings.Join(names, ",") + "|" + reason
				g, ok := cookieCache[k]
				if !ok {
					g = &cookieCacheGroup{ex: ex, reason: reason, cookies: names}
					cookieCache[k] = g
					cookieOrder = append(cookieOrder, k)
				}
				g.pages++
				if len(g.examples) < 5 {
					g.examples = append(g.examples, ex.Request.URL.Path)
				}
			}
		}
	}
	for _, k := range cookieOrder {
		g := cookieCache[k]
		h := g.ex.Response.Header
		emitHeader(env, g.ex, ruleCookieCache, strings.Join(g.cookies, ","), "Cache-Control: "+strings.Join(h.Values("Cache-Control"), ", "),
			map[string]string{"cache_control": strings.Join(h.Values("Cache-Control"), ", "), "reason": g.reason,
				"cookies": strings.Join(g.cookies, ", "), "pages": strconv.Itoa(g.pages), "examples": strings.Join(g.examples, ", ")})
	}
	if personalAt != nil {
		cc := strings.Join(personalAt.Response.Header.Values("Cache-Control"), ", ")
		emitHeader(env, personalAt, rulePersonalCache, "", "Cache-Control: "+cc, map[string]string{
			"pages": strings.Join(personal, ", "), "cache_control": cc,
			"why": "the pages show the signed-in account's name",
		})
	}
	return nil
}

// privateCache reports a Cache-Control that keeps a response out of shared
// caches: no-store or private.
func privateCache(h http.Header) bool {
	cc := strings.ToLower(strings.Join(h.Values("Cache-Control"), ","))
	return strings.Contains(cc, "no-store") || strings.Contains(cc, "private")
}

// cacheHeaders lists the cache headers a response has, for evidence.
func cacheHeaders(h http.Header) string {
	var out []string
	for _, name := range []string{"CF-Cache-Status", "X-Cache", "X-Cache-Status", "X-Proxy-Cache", "X-Drupal-Cache", "Age", "X-Varnish"} {
		if v := h.Get(name); v != "" {
			out = append(out, name+": "+v)
		}
	}
	return strings.Join(out, "; ")
}

// staticAsset reports a script, stylesheet, or other static file.
func staticAsset(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "css") || strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") {
		return true
	}
	switch strings.ToLower(path.Ext(ex.Request.URL.Path)) {
	case ".js", ".mjs", ".css", ".map", ".woff", ".woff2", ".ttf", ".svg", ".png", ".jpg", ".gif", ".ico", ".webp":
		return true
	}
	return false
}
