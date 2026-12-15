// Package web contains passive checks of HTTP responses, plus a few
// lightweight probes (HTTP methods, CORS).
package web

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/software"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Headers{}) }

const (
	ruleHSTSMissing       = "http.headers.hsts.missing"
	ruleHSTSWeak          = "http.headers.hsts.weak"
	ruleHSTSPartial       = "http.headers.hsts.partial"
	ruleXFOMissing        = "http.headers.x-frame-options.missing"
	ruleXFOAllowFrom      = "http.headers.x-frame-options.allow-from"
	ruleXFOInvalid        = "http.headers.x-frame-options.invalid"
	ruleXCTOMissing       = "http.headers.x-content-type-options.missing"
	ruleReferrerMissing   = "http.headers.referrer-policy.missing"
	rulePermissionsMiss   = "http.headers.permissions-policy.missing"
	ruleXSSProtection     = "http.headers.x-xss-protection.deprecated"
	ruleServerVersion     = "http.headers.server.version-disclosure"
	rulePoweredBy         = "http.headers.x-powered-by.disclosure"
	ruleXPingback         = "http.headers.x-pingback.disclosure"
	ruleXBackendServer    = "http.headers.x-backend-server.disclosure"
	ruleXRuntime          = "http.headers.x-runtime.disclosure"
	ruleVia               = "http.headers.via.disclosure"
	ruleXAspNetVersion    = "http.headers.x-aspnet-version.disclosure"
	ruleXAspNetMvcVersion = "http.headers.x-aspnetmvc-version.disclosure"
	ruleIsolationMissing  = "http.headers.cross-origin-isolation.missing"
	ruleIsolationInvalid  = "http.headers.cross-origin-isolation.invalid"
	ruleFrameAncestors    = "http.headers.frame-ancestors.missing"
	ruleCOOPUnsafe        = "http.headers.coop.unsafe-none"
)

// isolationValues are the values browsers recognize for the cross-origin
// isolation headers (parameters such as report-to aside).
var isolationValues = map[string][]string{
	"Cross-Origin-Opener-Policy":   {"unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups"},
	"Cross-Origin-Embedder-Policy": {"unsafe-none", "require-corp", "credentialless"},
	"Cross-Origin-Resource-Policy": {"same-site", "same-origin", "cross-origin"},
}

// isolationHeaders is isolationValues' keys, in a fixed order.
var isolationHeaders = []string{"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy"}

// isolationValue returns a header's value without its parameters, lower
// case.
func isolationValue(v string) string {
	v, _, _ = strings.Cut(v, ";")
	return strings.ToLower(strings.TrimSpace(v))
}

var versionPattern = regexp.MustCompile(`\d+\.\d+`)

// disclosure lists headers that reveal technology or infrastructure.
var disclosure = []struct {
	rule, header string
	match        func(string) bool
}{
	{rulePoweredBy, "X-Powered-By", nonEmpty},
	{ruleServerVersion, "Server", versionPattern.MatchString},
	{ruleXPingback, "X-Pingback", nonEmpty},
	{ruleXBackendServer, "X-Backend-Server", nonEmpty},
	{ruleXRuntime, "X-Runtime", nonEmpty},
	{ruleVia, "Via", nonEmpty},
	{ruleXAspNetVersion, "X-AspNet-Version", nonEmpty},
	{ruleXAspNetMvcVersion, "X-AspNetMvc-Version", nonEmpty},
}

func nonEmpty(v string) bool { return strings.TrimSpace(v) != "" }

// Headers inspects response headers for missing security headers,
// deprecated or obsolete ones, and technology disclosure.
//
// Missing security headers are reported once per site, on the target page
// (or the first HTML page collected): a site either sets them consistently or
// the gap is the site's, and per-page reports would bury other results.
// Disclosure and deprecated headers are checked on every collected page and
// reported once per distinct value.
type Headers struct{}

func (Headers) Meta() engine.Meta {
	rules := []string{ruleHSTSMissing, ruleHSTSWeak, ruleHSTSPartial, ruleFrameAncestors, ruleCOOPUnsafe, ruleXFOMissing, ruleXFOAllowFrom, ruleXFOInvalid, ruleXCTOMissing,
		ruleReferrerMissing, rulePermissionsMiss, ruleXSSProtection, ruleIsolationMissing, ruleIsolationInvalid}
	for _, d := range disclosure {
		rules = append(rules, d.rule)
	}
	return engine.Meta{
		ID:   "http.headers",
		Name: "Response headers",
		Description: "Checks for missing security headers (HSTS, including a weak max-age, X-Frame-Options, X-Content-Type-Options, " +
			"Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and -Resource-Policy), values browsers don't " +
			"recognize, obsolete headers, and headers that disclose technology. " +
			"Content-Security-Policy has its own check (http.csp).",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"headers"},
		Rules:         rules,
		Observes:      []string{"hsts"},
	}
}

// pages returns collected responses in a deterministic order (the target
// first, then by URL), so "first page seen" choices, and therefore finding
// locations and fingerprints, do not depend on which discovery check
// finished first.
func pages(env *engine.Env) []*httpx.Exchange {
	return facts.SortedPages(env.KB)
}

func isHTML(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html")
}

func location(ex *httpx.Exchange) finding.Location {
	return finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method}
}

func emitHeader(env *engine.Env, ex *httpx.Exchange, rule, key, highlight string, data map[string]string) {
	ev := ex.Evidence()
	ev.Highlight = highlight
	ev.Data = data
	env.Emit(finding.Finding{
		RuleID:     rule,
		Confidence: finding.ConfidenceCertain,
		Location:   location(ex),
		Key:        key,
		Evidence:   ev,
	})
}

func (Headers) Run(_ context.Context, env *engine.Env) error {
	root, ok := engine.Get(env.KB, facts.Root)
	if !ok {
		return nil
	}
	all := pages(env)

	if strings.EqualFold(root.Request.URL.Scheme, "https") {
		// The verdict tls.grade reads (SSL Labs' A+ needs HSTS).
		engine.Append(env.KB, facts.TLSRules, "hsts:checked")
		if v := root.Response.Header.Get("Strict-Transport-Security"); v == "" {
			engine.Append(env.KB, facts.TLSRules, ruleHSTSMissing)
			emitHeader(env, root, ruleHSTSMissing, "", "", nil)
		} else {
			d := parseHSTS(v)
			env.Observe(finding.Observation{Kind: "hsts", Subject: root.Request.URL.String(), Value: v, Data: d})
			if problem := hstsProblem(d["max_age"]); problem != "" {
				engine.Append(env.KB, facts.TLSRules, ruleHSTSWeak)
				emitHeader(env, root, ruleHSTSWeak, "", "Strict-Transport-Security: "+v,
					map[string]string{"max_age": d["max_age"], "problem": problem})
			} else if short := hstsShortfalls(d); len(short) > 0 {
				emitHeader(env, root, ruleHSTSPartial, "", "Strict-Transport-Security: "+v,
					map[string]string{"max_age": d["max_age"], "include_subdomains": d["include_subdomains"],
						"problem": strings.Join(short, "; ")})
			}
		}
	}

	// Site-level security headers, judged on the first HTML page.
	var page *httpx.Exchange
	if isHTML(root) && root.Response.StatusCode < 300 {
		page = root
	} else {
		for _, ex := range all {
			if isHTML(ex) && ex.Response.StatusCode < 300 {
				page = ex
				break
			}
		}
	}
	if page != nil {
		h := page.Response.Header
		csp := strings.ToLower(strings.Join(h.Values("Content-Security-Policy"), ";"))
		if !strings.Contains(csp, "frame-ancestors") {
			switch v := strings.Join(h.Values("X-Frame-Options"), ", "); {
			case v == "":
				emitHeader(env, page, ruleXFOMissing, "", "", nil)
			case !validXFO(v) && !strings.Contains(strings.ToLower(v), "allow-from"):
				// ALLOWALL (Rails), conflicting values, or a typo: browsers
				// ignore the header, so the page can be framed.
				emitHeader(env, page, ruleXFOInvalid, v, "X-Frame-Options: "+v, map[string]string{"value": v})
			case validXFO(v):
				// Framing is blocked, by the older header alone: CSP's
				// frame-ancestors is the standard, and can allow chosen sites.
				emitHeader(env, page, ruleFrameAncestors, "", "X-Frame-Options: "+v, map[string]string{"x_frame_options": v})
			}
		}
		if v := h.Get("X-Content-Type-Options"); !strings.EqualFold(strings.TrimSpace(v), "nosniff") {
			emitHeader(env, page, ruleXCTOMissing, "", "", map[string]string{"value": v})
		}
		if h.Get("Referrer-Policy") == "" {
			emitHeader(env, page, ruleReferrerMissing, "", "", nil)
		}
		if h.Get("Permissions-Policy") == "" && h.Get("Feature-Policy") == "" {
			emitHeader(env, page, rulePermissionsMiss, "", "", nil)
		}
		if v := h.Get("Cross-Origin-Opener-Policy"); isolationValue(v) == "unsafe-none" {
			emitHeader(env, page, ruleCOOPUnsafe, "", "Cross-Origin-Opener-Policy: "+v, map[string]string{"value": v})
		}
		// COOP and CORP protect any page; COEP only matters for pages that
		// need cross-origin isolation, so its absence alone is not reported.
		if h.Get("Cross-Origin-Opener-Policy") == "" || h.Get("Cross-Origin-Resource-Policy") == "" {
			data := map[string]string{}
			var missing []string
			for _, name := range isolationHeaders {
				if v := h.Get(name); v != "" {
					data[strings.ToLower(name)] = v
				} else if name != "Cross-Origin-Embedder-Policy" {
					missing = append(missing, name)
				}
			}
			data["missing"] = strings.Join(missing, ", ")
			emitHeader(env, page, ruleIsolationMissing, "", "", data)
		}
	}

	// Per-page: disclosure and obsolete headers, each distinct value once.
	seen := map[string]bool{}
	once := func(rule, value string) bool {
		k := rule + "|" + value
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	// Error pages too: a server may name itself only when it answers an
	// error (its default 404 page's headers), as yawast-ng's checks saw.
	disclosing := append(append([]*httpx.Exchange{}, all...), engine.Slice(env.KB, facts.ErrorPages)...)
	for _, ex := range disclosing {
		h := ex.Response.Header
		for _, d := range disclosure {
			for _, v := range h.Values(d.header) {
				// X-Runtime is how long the request took: a value per
				// response (Redmine's 528 pages, 528 findings), one finding.
				key := v
				if d.header == "X-Runtime" {
					key = ""
				}
				if d.match(v) && once(d.rule, key) {
					var data map[string]string
					// Apache lists its modules and runtimes after the server.
					if c := software.Components(v); len(c) > 1 {
						data = map[string]string{"components": strings.Join(c, ", ")}
					}
					emitHeader(env, ex, d.rule, v, d.header+": "+v, data)
				}
			}
		}
		for _, v := range h.Values("X-Frame-Options") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "allow-from") && once(ruleXFOAllowFrom, v) {
				emitHeader(env, ex, ruleXFOAllowFrom, v, "X-Frame-Options: "+v, nil)
			}
		}
		// "0" is the recommended value: it disables the legacy auditor.
		for _, name := range isolationHeaders {
			for _, v := range h.Values(name) {
				if !slices.Contains(isolationValues[name], isolationValue(v)) && once(ruleIsolationInvalid, name+": "+v) {
					emitHeader(env, ex, ruleIsolationInvalid, name, name+": "+v,
						map[string]string{"header": name, "value": v, "valid": strings.Join(isolationValues[name], ", ")})
				}
			}
		}
		if v := strings.TrimSpace(h.Get("X-XSS-Protection")); v != "" && v != "0" && once(ruleXSSProtection, v) {
			emitHeader(env, ex, ruleXSSProtection, v, "X-XSS-Protection: "+v, nil)
		}
	}
	return nil
}

// hstsMinAge is the shortest HSTS max-age not reported as weak: 180 days,
// so a policy outlives the gaps between a typical user's visits.
const hstsMinAge = 180 * 24 * 60 * 60

// hstsProblem judges an HSTS max-age (as sent): "" when it is adequate.
func hstsProblem(maxAge string) string {
	if maxAge == "" {
		return "no max-age directive: browsers ignore the header"
	}
	n, err := strconv.ParseUint(maxAge, 10, 64)
	switch {
	case err != nil:
		return "max-age is not a number: browsers ignore the header"
	case n == 0:
		return "max-age=0 tells browsers to forget the policy"
	case n < hstsMinAge:
		return fmt.Sprintf("max-age is %d seconds (%s), below 180 days", n, ageText(n))
	}
	return ""
}

// hstsFullAge is the max-age of a full policy: a year, as OWASP ASVS
// (V3.4.1) and the browsers' preload list ask.
const hstsFullAge = 365 * 24 * 60 * 60

// hstsShortfalls lists how a working HSTS policy falls short of a full
// one: under a year, or not covering subdomains.
func hstsShortfalls(d map[string]string) []string {
	var out []string
	if n, err := strconv.ParseUint(d["max_age"], 10, 64); err == nil && n < hstsFullAge {
		out = append(out, fmt.Sprintf("max-age is %s, under a year", ageText(n)))
	}
	if d["include_subdomains"] != "true" {
		out = append(out, "no includeSubDomains: the site's subdomains aren't covered")
	}
	return out
}

// ageText renders a duration in seconds as days, hours, or seconds.
func ageText(n uint64) string {
	switch {
	case n >= 86400:
		return fmt.Sprintf("%d days", n/86400)
	case n >= 3600:
		return fmt.Sprintf("%d hours", n/3600)
	}
	return fmt.Sprintf("%d seconds", n)
}

// parseHSTS returns the directives of a Strict-Transport-Security header:
// max_age (seconds, as sent), include_subdomains, and preload.
func parseHSTS(v string) map[string]string {
	out := map[string]string{"include_subdomains": "false", "preload": "false"}
	for _, d := range strings.Split(v, ";") {
		name, val, _ := strings.Cut(strings.TrimSpace(d), "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "max-age":
			out["max_age"] = strings.Trim(strings.TrimSpace(val), `"`)
		case "includesubdomains":
			out["include_subdomains"] = "true"
		case "preload":
			out["preload"] = "true"
		}
	}
	return out
}

// validXFO reports an X-Frame-Options value browsers enforce: DENY or
// SAMEORIGIN, alone (repeated is fine; conflicting values are ignored).
func validXFO(v string) bool {
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		seen[strings.ToLower(strings.TrimSpace(part))] = true
	}
	return len(seen) == 1 && (seen["deny"] || seen["sameorigin"])
}
