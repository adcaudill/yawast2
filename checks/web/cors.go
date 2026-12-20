package web

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CORS{}) }

const (
	ruleCORSWildcard  = "http.cors.wildcard"
	ruleCORSReflected = "http.cors.origin-reflected"
	ruleCORSSubdomain = "http.cors.subdomain-trusted"
	ruleCORSInsecure  = "http.cors.http-origin-trusted"
	ruleCORSPrivate   = "http.cors.private-network"
)

// maxPrivateNetworkPages bounds the pages sent a private network preflight.
const maxPrivateNetworkPages = 3

// maxCORSPages bounds how many pages are probed with foreign origins.
const maxCORSPages = 50

// CORS checks cross-origin resource sharing policy. Wildcard origins are
// found passively. Each collected page is then requested with origins an
// attacker can use, each reported only when the response allows it with
// credentials (without them, an allowed origin reads no more than a
// wildcard gives):
//
//   - any origin an attacker can have: a random foreign one, "null" (a
//     sandboxed iframe's), the site's name followed by another domain
//     (https://example.com.<random>.example.net, an allow-list checked by
//     prefix), the site's domain with a prefix (https://<random>example.com,
//     checked by suffix), and a subdomain's name followed by another domain
//     (https://<random>.example.com.<random>.example.net, a subdomain
//     pattern not anchored at the end, as Python's re.match is);
//   - where the page allows the site's own origin (it runs an allow-list),
//     the site's name followed by a character browsers accept in host
//     names and another domain (https://example.com_.<random>.example.net:
//     "_" in every browser; "`", "!", "~", and others in Safari), which
//     passes a pattern that ends the name with a word boundary or "not a
//     dot", and the site's name with the dot before its domain as a letter
//     (https://apixexample.com, a domain anyone can register, for a pattern
//     whose dots aren't escaped);
//   - failing those, any subdomain of the site's domain (one taken over, or
//     with an XSS, reads the site as its users), and, on HTTPS, the site's
//     own name over http:// (an attacker on the network can answer for it).
//
// A page answering "*" with credentials (which browsers refuse) is asked
// again from the foreign origin with a cookie, as a signed-in user's
// browser asks: Starlette's CORSMiddleware with allow_origins=["*"] and
// allow_credentials=True reflects the origin then.
//
// A few pages are also sent a preflight from a foreign origin asking for
// private network access (Access-Control-Request-Private-Network: true):
// browsers let a public site's page send requests to a server on a
// private network only when that server allows it, and one allowing it
// for any origin is reachable through any page its users visit
// (Flask-CORS before 5.0.0 allowed it by default, CVE-2024-6221).
type CORS struct{}

func (CORS) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cors",
		Name: "CORS policy",
		Description: "Reports Access-Control-Allow-Origin: * and probes pages with foreign, null, look-alike " +
			"(prefix and suffix matches, characters browsers accept in host names, unescaped dots), subdomain, " +
			"and http:// origins, to find those allowed together with Access-Control-Allow-Credentials, and sends a " +
			"private network preflight to see whether any origin may reach the site from a public page.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"cors", "headers"},
		Rules:         []string{ruleCORSWildcard, ruleCORSReflected, ruleCORSSubdomain, ruleCORSInsecure, ruleCORSPrivate},
	}
}

func (CORS) Run(ctx context.Context, env *engine.Env) error {
	if f := probePrivateNetwork(ctx, env); f != nil {
		env.Emit(*f)
	}
	probed := 0
	seen := map[string]bool{}
	lf := &langflowSeen{}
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
		probeOrigins(ctx, env, ex, lf)
	}
	return nil
}

// langflowSeen records whether the target is Langflow (its
// /api/v1/version names the package), asked once.
type langflowSeen struct{ asked, is bool }

func (l *langflowSeen) check(ctx context.Context, env *engine.Env) bool {
	if l.asked {
		return l.is
	}
	l.asked = true
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/v1/version"}).String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return false
	}
	var v struct {
		Package string `json:"package"`
	}
	l.is = json.Unmarshal(ex.Body, &v) == nil && v.Package == "Langflow"
	return l.is
}

// corsOrigin is an origin to try, the rule it's reported under, and what
// it shows.
type corsOrigin struct{ origin, rule, kind string }

// corsOrigins are the origins to try on page: first those any attacker can
// have (the first one allowed is reported, the rest not tried), then those
// that need a subdomain or the network (each reported).
func corsOrigins(page *url.URL) (anyone, trusted []corsOrigin) {
	host := strings.ToLower(page.Hostname())
	anyone = []corsOrigin{
		{"https://" + inject.Token(10) + ".example.net", ruleCORSReflected, "any origin"},
		{"null", ruleCORSReflected, "null origin"},
		{"https://" + host + "." + inject.Token(8) + ".example.net", ruleCORSReflected,
			"the site's name followed by another domain (an allow-list checked by prefix)"},
	}
	if domain := siteDomain(host); domain != "" {
		anyone = append(anyone,
			corsOrigin{"https://" + inject.Token(8) + domain, ruleCORSReflected,
				"another domain ending in the site's (an allow-list checked by suffix)"},
			corsOrigin{"https://" + inject.Token(6) + "." + domain + "." + inject.Token(8) + ".example.net", ruleCORSReflected,
				"a subdomain's name followed by another domain (a subdomain pattern not anchored at the end)"})
		trusted = append(trusted, corsOrigin{"https://" + inject.Token(8) + "." + domain, ruleCORSSubdomain, "any subdomain"})
	}
	if strings.EqualFold(page.Scheme, "https") {
		trusted = append(trusted, corsOrigin{"http://" + strings.ToLower(page.Host), ruleCORSInsecure, "the site over http://"})
	}
	return anyone, trusted
}

// hostChars are characters browsers accept in a host name after the site's
// own: "_" in every browser, the rest in Safari.
var hostChars = []struct{ char, browsers string }{
	{"_", "every browser"},
	{"`", "Safari"}, {"!", "Safari"}, {"~", "Safari"}, {"$", "Safari"}, {"&", "Safari"}, {"'", "Safari"},
	{"(", "Safari"}, {")", "Safari"}, {"*", "Safari"}, {"+", "Safari"}, {",", "Safari"}, {";", "Safari"},
	{"=", "Safari"}, {"{", "Safari"}, {"}", "Safari"}, {"|", "Safari"},
}

// lookAlikes are the origins that pass a pattern for the site's name that
// ends it badly (a character browsers accept in host names after it), or
// doesn't escape its dots (the dot before the site's domain as a letter: a
// domain anyone can register).
func lookAlikes(page *url.URL) []corsOrigin {
	host := strings.ToLower(page.Hostname())
	scheme := strings.ToLower(page.Scheme)
	var out []corsOrigin
	if domain := siteDomain(host); domain != "" && host != domain && strings.HasSuffix(host, "."+domain) {
		sub := strings.TrimSuffix(host, "."+domain)
		out = append(out, corsOrigin{scheme + "://" + sub + "x" + domain, ruleCORSReflected,
			"the site's name with a letter for the dot before its domain, a domain anyone can register (a pattern whose dots aren't escaped)"})
	}
	// The site's own origin as the allow-list has it: its host, and port
	// if it has one.
	name := strings.ToLower(page.Host)
	for _, c := range hostChars {
		out = append(out, corsOrigin{scheme + "://" + name + c.char + "." + inject.Token(8) + ".example.net", ruleCORSReflected,
			"the site's name followed by \"" + c.char + "\" and another domain, a host name " + c.browsers +
				" accepts (a pattern that ends the name with a word boundary or \"not a dot\")"})
	}
	return out
}

// siteDomain is the registrable domain of host (example.com for
// www.example.com), or host itself when it has none (an intranet name, or
// localhost); "" for an IP address.
func siteDomain(host string) string {
	if net.ParseIP(host) != nil || host == "" {
		return ""
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// probeOrigins tries page with each of corsOrigins.
func probeOrigins(ctx context.Context, env *engine.Env, page *httpx.Exchange, lf *langflowSeen) {
	anyone, trusted := corsOrigins(page.Request.URL)
	report := func(o corsOrigin, r *httpx.Exchange) {
		ev := r.Evidence()
		ev.Payload = "Origin: " + o.origin
		ev.Highlight = "Access-Control-Allow-Origin: " + o.origin
		ev.Data = map[string]string{"origin": o.origin, "allowed": o.kind, "credentials": "true"}
		env.Emit(finding.Finding{
			RuleID: o.rule, Confidence: finding.ConfidenceCertain,
			Location: location(page), Evidence: ev,
		})
	}
	for i, o := range anyone {
		r, wildcard := probeOriginWith(ctx, env, page.Request.URL.String(), o.origin, false)
		// "*" with credentials, which browsers refuse, is what Starlette's
		// (and FastAPI's) CORSMiddleware answers with allow_origins=["*"]
		// and allow_credentials=True to a request without a cookie: one
		// with a cookie, as a signed-in user's browser sends, gets the
		// origin back (Langflow before 1.7.0, CVE-2025-34291).
		if r == nil && wildcard && i == 0 {
			if r, _ = probeOriginWith(ctx, env, page.Request.URL.String(), o.origin, true); r != nil {
				ev := r.Evidence()
				ev.Payload = "Origin: " + o.origin + " (with a cookie)"
				ev.Highlight = "Access-Control-Allow-Origin: " + o.origin
				ev.Data = map[string]string{"origin": o.origin, "allowed": o.kind, "credentials": "true",
					"with": "a cookie: the server answers \"*\" without one and reflects the origin for a request that carries " +
						"one, as a signed-in user's browser does (Starlette's CORSMiddleware with allow_origins=[\"*\"] and allow_credentials=True)"}
				// Langflow's defaults, unchanged by the releases its
				// advisory calls fixed: any origin reads its refresh
				// endpoint's tokens (the refresh cookie is SameSite=None).
				if lf.check(ctx, env) {
					ev.Data["cve"] = "CVE-2025-34291"
					ev.Data["product"] = "Langflow: with its default settings (any origin, with credentials; the refresh token's cookie " +
						"SameSite=None), any site a signed-in user visits reads new tokens from /api/v1/refresh and takes over the " +
						"account (CVE-2025-34291; the defaults are unchanged in the releases called fixed). Set LANGFLOW_CORS_ORIGINS " +
						"to the site's own origins (or LANGFLOW_CORS_ALLOW_CREDENTIALS=false) and LANGFLOW_REFRESH_SAME_SITE=lax"
				}
				env.Emit(finding.Finding{RuleID: o.rule, Confidence: finding.ConfidenceCertain, Location: location(page), Evidence: ev})
				return
			}
		}
		if r != nil {
			report(o, r)
			return // any origin an attacker likes: the narrower ones add nothing
		}
	}
	// The look-alikes an allow-list's pattern may pass, where there is one.
	own := strings.ToLower(page.Request.URL.Scheme + "://" + page.Request.URL.Host)
	if probeOrigin(ctx, env, page.Request.URL.String(), own) != nil {
		for _, o := range lookAlikes(page.Request.URL) {
			if ctx.Err() != nil {
				return
			}
			if r := probeOrigin(ctx, env, page.Request.URL.String(), o.origin); r != nil {
				report(o, r)
				break
			}
		}
	}
	for _, o := range trusted {
		if r := probeOrigin(ctx, env, page.Request.URL.String(), o.origin); r != nil {
			report(o, r)
		}
	}
}

func probeOrigin(ctx context.Context, env *engine.Env, rawURL, origin string) *httpx.Exchange {
	ex, _ := probeOriginWith(ctx, env, rawURL, origin, false)
	return ex
}

// probeOriginWith asks rawURL from origin (with a cookie of its own if
// cookie): the exchange when the answer allows the origin with credentials,
// and whether it answered "*" with credentials instead.
func probeOriginWith(ctx context.Context, env *engine.Env, rawURL, origin string, cookie bool) (*httpx.Exchange, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Origin", origin)
	if cookie {
		req.Header.Set("Cookie", "yawast_cors=1")
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, false
	}
	h := ex.Response.Header
	creds, _ := strconv.ParseBool(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")))
	allowed := strings.TrimSpace(h.Get("Access-Control-Allow-Origin"))
	if allowed == origin && creds && !wpREST(h) {
		return ex, false
	}
	return nil, allowed == "*" && creds
}

// wpREST recognizes WordPress's REST API, which reflects every origin with
// credentials by design: it treats a request signed in by cookie alone as
// signed out unless it carries the X-WP-Nonce a page of the site's own
// gives, which another origin can't read. So a foreign origin reads only
// what anyone can.
// probePrivateNetwork sends a few of the site's pages a preflight from a
// foreign origin asking for private network access, and reports the first
// that allows it for that origin (or any).
func probePrivateNetwork(ctx context.Context, env *engine.Env) *finding.Finding {
	tried := 0
	seen := map[string]bool{}
	for _, page := range pages(env) {
		u := page.Request.URL
		if tried >= maxPrivateNetworkPages || ctx.Err() != nil {
			break
		}
		if seen[u.Path] || page.Request.Method != http.MethodGet || page.Response.StatusCode >= 400 ||
			!strings.EqualFold(u.Host, env.Target.Host) {
			continue
		}
		seen[u.Path] = true
		tried++
		origin := "https://" + strings.ToLower(inject.Letters(10)) + ".example.net"
		req, err := http.NewRequestWithContext(ctx, http.MethodOptions, u.String(), nil)
		if err != nil {
			continue
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", http.MethodGet)
		req.Header.Set("Access-Control-Request-Private-Network", "true")
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		h := ex.Response.Header
		allowed := h.Get("Access-Control-Allow-Origin")
		if !strings.EqualFold(strings.TrimSpace(h.Get("Access-Control-Allow-Private-Network")), "true") ||
			(allowed != "*" && allowed != origin) {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = "OPTIONS with Origin: " + origin + ", Access-Control-Request-Private-Network: true"
		ev.Highlight = "Access-Control-Allow-Private-Network: true"
		ev.Data = map[string]string{"origin": origin, "allowed_origin": allowed,
			"shown": "a preflight from a foreign origin asking for private network access was allowed: a public page " +
				"any user of the site visits may send it requests on the user's network"}
		return &finding.Finding{RuleID: ruleCORSPrivate, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: u.String(), Method: http.MethodOptions}, Evidence: ev}
	}
	return nil
}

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
