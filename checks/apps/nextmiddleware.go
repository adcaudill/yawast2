package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(NextMiddleware{}) }

const (
	ruleNextMiddleware = "app.nextjs.cve-2025-29927"
	maxNextPages       = 5
)

// nextSubrequest are the x-middleware-subrequest values Next.js's releases
// take as "this request already ran the middleware": the middleware's
// module name (12.2 to 13), five times over (the recursion limit, 14 and
// 15), with or without a src/ directory, and 12.0 and 12.1's pages
// middleware.
var nextSubrequest = []string{
	"middleware:middleware:middleware:middleware:middleware",
	"src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
	"middleware",
	"src/middleware",
	"pages/_middleware",
}

// NextMiddleware checks Next.js for CVE-2025-29927 (before 12.3.5,
// 13.5.9, 14.2.25, and 15.2.3): a request whose x-middleware-subrequest
// header names the middleware skips it, so whatever the middleware
// enforces (signing in, authorization, redirects, headers) doesn't apply.
//
// On a Next.js site, it takes the pages the scan saw the middleware turn
// away (a redirect, or 401 or 403) and asks for each again with the
// header; a page served (200) with it, and turned away again without it,
// is reported. GET requests only: it reads pages. Validated on 15.2.2 and
// 15.5.6 in test/labs/nextjs.
type NextMiddleware struct{}

func (NextMiddleware) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.nextjs-middleware",
		Name: "Next.js middleware bypass (CVE-2025-29927)",
		Description: "On Next.js sites, asks for pages that were redirected or refused again with an " +
			"x-middleware-subrequest header naming the middleware: served with it, and refused again without it, " +
			"the middleware's checks can be skipped. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "nextjs", "node", "auth"},
		Rules:         []string{ruleNextMiddleware},
	}
}

// isNext reports a Next.js response.
func isNext(ex *httpx.Exchange) bool {
	return strings.Contains(ex.Response.Header.Get("X-Powered-By"), "Next.js") ||
		bytes.Contains(ex.Body, []byte("/_next/static/")) || ex.Response.Header.Get("X-Nextjs-Cache") != ""
}

// turnedAway is a response the middleware may have given: a redirect, or
// a refusal.
func turnedAway(code int) bool {
	return code == http.StatusUnauthorized || code == http.StatusForbidden || (code >= 300 && code < 400)
}

func (NextMiddleware) Run(ctx context.Context, env *engine.Env) error {
	var candidates []*url.URL
	seen := map[string]bool{}
	next := false
	for _, ex := range pages(env) {
		next = next || isNext(ex)
		u := ex.Request.URL
		if ex.Request.Method == http.MethodGet && turnedAway(ex.Response.StatusCode) && !seen[u.String()] && len(candidates) < maxNextPages {
			seen[u.String()] = true
			candidates = append(candidates, u)
		}
	}
	if !next {
		return nil
	}
	get := func(u, sub string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil
		}
		if sub != "" {
			req.Header.Set("X-Middleware-Subrequest", sub)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	for _, u := range candidates {
		for _, sub := range nextSubrequest {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			ex := get(u.String(), sub)
			if ex == nil || ex.Response.StatusCode != http.StatusOK {
				continue
			}
			// Still turned away without the header (not a page that
			// changed between requests).
			plain := get(u.String(), "")
			if plain == nil || !turnedAway(plain.Response.StatusCode) {
				break
			}
			ev := ex.Evidence()
			ev.Payload = "x-middleware-subrequest: " + sub
			ev.Data = map[string]string{"header": sub,
				"shown": "served (200) with the header; without it, " + strconv.Itoa(plain.Response.StatusCode) + " " +
					strings.TrimSpace(plain.Response.Header.Get("Location"))}
			env.Emit(finding.Finding{RuleID: ruleNextMiddleware, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: u.String(), Method: http.MethodGet, Parameter: "x-middleware-subrequest", ParameterIn: "header"},
				Evidence: ev})
			return nil
		}
	}
	return nil
}
