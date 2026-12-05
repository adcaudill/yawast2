package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CachePoisoning{}) }

const ruleCachePoisoning = "http.cache-poisoning"

// unkeyedHeaders are request headers that applications often use to build
// URLs but caches rarely include in their keys.
var unkeyedHeaders = []string{"X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override", "Forwarded"}

// cacheBuster is the query parameter that gives every probe its own cache
// entry, so no real page is ever poisoned.
const cacheBuster = "ywcb"

// CachePoisoning looks for web cache poisoning through unkeyed headers: it
// requests a page under a unique URL (a random query parameter, so the
// cached copy is the scanner's own and no visitor ever gets it) with a
// header naming a forged host, then requests the same URL without the
// header. The forged host in the second response means a cache stored the
// first response and serves it to anyone. It tries the target and up to
// four crawled pages, those that show signs of a cache first.
type CachePoisoning struct{}

func (CachePoisoning) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cache-poisoning",
		Name: "Web cache poisoning",
		Description: "Requests pages under unique cache-busting URLs with forged-host headers (X-Forwarded-Host " +
			"and similar), and reports responses a cache then serves to requests without the header.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"headers", "cache", "deployment"},
		Rules:         []string{ruleCachePoisoning},
	}
}

func (CachePoisoning) Run(ctx context.Context, env *engine.Env) error {
	urls := cachedPages(env)
	for _, header := range unkeyedHeaders {
		for _, raw := range urls {
			if err := ctx.Err(); err != nil {
				return err
			}
			if f := poison(ctx, env, raw, header); f != nil {
				env.Emit(*f)
				break // one finding per header
			}
		}
	}
	return nil
}

func poison(ctx context.Context, env *engine.Env, raw, header string) *finding.Finding {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	q := u.Query()
	q.Set(cacheBuster, inject.Token(10))
	u.RawQuery = q.Encode()
	forged := inject.Letters(10) + ".example.net"
	value := forged
	if header == "Forwarded" {
		value = "host=" + forged
	}

	get := func(withHeader bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		if withHeader {
			req.Header.Set(header, value)
		}
		return env.HTTP.Do(req)
	}
	first, err := get(true)
	if err != nil || !strings.Contains(string(first.Body)+first.Response.Header.Get("Location"), forged) {
		return nil // not reflected: nothing to cache
	}
	second, err := get(false)
	if err != nil || !strings.Contains(string(second.Body)+second.Response.Header.Get("Location"), forged) {
		return nil
	}
	ev := second.Evidence()
	ev.Payload = header + ": " + value
	ev.Highlight = forged
	data := map[string]string{"header": header, "cache_buster": cacheBuster + "=" + q.Get(cacheBuster)}
	for _, h := range []string{"Age", "X-Cache", "CF-Cache-Status", "X-Cache-Status", "Cache-Control"} {
		if v := second.Response.Header.Get(h); v != "" {
			data[strings.ToLower(h)] = v
		}
	}
	ev.Data = data
	return &finding.Finding{RuleID: ruleCachePoisoning, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: raw, Method: http.MethodGet}, Key: header, Evidence: ev}
}

// maxCachePages bounds the pages tried.
const maxCachePages = 5

// cachedPages returns the target, then crawled HTML pages whose responses
// show a cache (Age, X-Cache, CF-Cache-Status, or public caching), then
// others, up to maxCachePages.
func cachedPages(env *engine.Env) []string {
	out := []string{env.Target.String()}
	seen := map[string]bool{env.Target.String(): true}
	var cached, other []string
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL.String()
		if seen[u] || ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 || !isHTML(ex) {
			continue
		}
		seen[u] = true
		h := ex.Response.Header
		cc := strings.ToLower(h.Get("Cache-Control"))
		if h.Get("Age") != "" || h.Get("X-Cache") != "" || h.Get("CF-Cache-Status") != "" || h.Get("X-Cache-Status") != "" ||
			strings.Contains(cc, "public") || strings.Contains(cc, "s-maxage") {
			cached = append(cached, u)
		} else {
			other = append(other, u)
		}
	}
	for _, u := range append(cached, other...) {
		if len(out) >= maxCachePages {
			break
		}
		out = append(out, u)
	}
	return out
}
