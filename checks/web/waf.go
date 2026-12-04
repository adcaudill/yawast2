package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WAF{}) }

const ruleWAF = "http.waf.detected"

// wafSignatures identify web application firewalls and CDNs by the
// headers and cookies they add. Each returns the signal that matched.
var wafSignatures = []struct {
	product, kind string
	match         func(h http.Header, cookies []string) string
}{
	{"Cloudflare", "waf/cdn", func(h http.Header, _ []string) string {
		if strings.EqualFold(h.Get("Server"), "cloudflare") {
			return "Server: cloudflare"
		}
		return headerPresent(h, "CF-RAY")
	}},
	{"Imperva Incapsula", "waf/cdn", func(h http.Header, c []string) string {
		if s := headerPresent(h, "X-Iinfo"); s != "" {
			return s
		}
		if v := h.Get("X-CDN"); strings.Contains(strings.ToLower(v), "incapsula") || strings.Contains(strings.ToLower(v), "imperva") {
			return "X-CDN: " + v
		}
		return cookiePrefix(c, "incap_ses_", "visid_incap_")
	}},
	{"Akamai", "waf/cdn", func(h http.Header, _ []string) string {
		if strings.HasPrefix(h.Get("Server"), "AkamaiGHost") || strings.HasPrefix(h.Get("Server"), "AkamaiNetStorage") {
			return "Server: " + h.Get("Server")
		}
		return ""
	}},
	{"Sucuri", "waf", func(h http.Header, _ []string) string {
		if strings.Contains(h.Get("Server"), "Sucuri") {
			return "Server: " + h.Get("Server")
		}
		return headerPresent(h, "X-Sucuri-ID")
	}},
	{"F5 BIG-IP ASM", "waf", func(_ http.Header, c []string) string {
		for _, cookie := range c {
			if name := cookieName(cookie); f5ASMCookie.MatchString(name) {
				return "cookie " + name
			}
		}
		return ""
	}},
	{"Barracuda", "waf", func(_ http.Header, c []string) string {
		return cookiePrefix(c, "barra_counter_session", "BNI__BARRACUDA_LB_COOKIE")
	}},
	{"FortiWeb", "waf", func(_ http.Header, c []string) string { return cookiePrefix(c, "FORTIWAFSID") }},
	{"ModSecurity", "waf", func(h http.Header, _ []string) string {
		if strings.Contains(strings.ToLower(h.Get("Server")), "mod_security") {
			return "Server: " + h.Get("Server")
		}
		return ""
	}},
	{"Amazon CloudFront", "cdn", func(h http.Header, _ []string) string { return headerPresent(h, "X-Amz-Cf-Id") }},
	{"Azure Front Door", "cdn", func(h http.Header, _ []string) string { return headerPresent(h, "X-Azure-Ref") }},
	{"Fastly", "cdn", func(h http.Header, _ []string) string { return headerPresent(h, "X-Fastly-Request-ID") }},
}

// f5ASMCookie matches BIG-IP ASM's TS cookies (TS followed by 6-12 hex
// digits), not the BIGipServer persistence cookie.
var f5ASMCookie = regexp.MustCompile(`^TS[0-9a-f]{6,12}(?:_\d+)?$`)

func headerPresent(h http.Header, name string) string {
	if v := h.Get(name); v != "" {
		return name + " header"
	}
	return ""
}

func cookieName(setCookie string) string {
	name, _, _ := strings.Cut(setCookie, "=")
	return strings.TrimSpace(name)
}

func cookiePrefix(cookies []string, prefixes ...string) string {
	for _, c := range cookies {
		name := cookieName(c)
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				return "cookie " + name
			}
		}
	}
	return ""
}

// WAF reports web application firewalls and CDNs in front of the site,
// recognized by their headers and cookies on collected responses. It sends
// no requests. Knowing a WAF is present helps interpret active results:
// blocked probes can hide issues.
type WAF struct{}

func (WAF) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.waf",
		Name:          "WAF and CDN detection",
		Description:   "Recognizes web application firewalls and CDNs (Cloudflare, Imperva, Akamai, F5, ...) by their headers and cookies.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"waf"},
		Rules:         []string{ruleWAF},
	}
}

func (WAF) Run(_ context.Context, env *engine.Env) error {
	reported := map[string]bool{}
	for _, ex := range pages(env) {
		h := ex.Response.Header
		cookies := h.Values("Set-Cookie")
		for _, s := range wafSignatures {
			if reported[s.product] {
				continue
			}
			if signal := s.match(h, cookies); signal != "" {
				reported[s.product] = true
				emitWAF(env, ex, s.product, s.kind, signal)
			}
		}
	}
	return nil
}

func emitWAF(env *engine.Env, ex *httpx.Exchange, product, kind, signal string) {
	ev := ex.Evidence()
	ev.Highlight = signal
	ev.Data = map[string]string{"product": product, "kind": kind, "signal": signal}
	env.Emit(finding.Finding{
		RuleID:     ruleWAF,
		Confidence: finding.ConfidenceFirm,
		Location:   finding.Location{URL: env.Target.String(), Method: http.MethodGet},
		Key:        product,
		Evidence:   ev,
	})
}
