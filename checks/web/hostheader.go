package web

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HostHeader{}) }

const ruleHostHeader = "http.host-header.reflected"

// maxHostHeaderPages bounds the pages requested with a forged host.
const maxHostHeaderPages = 8

// accountPage recognizes pages where a forged host matters most: password
// reset and account recovery, which mail links built from the host.
var accountPage = regexp.MustCompile(`(?i)reset|forgot|recover|password|signup|register|invite|verify`)

// HostHeader checks whether the site builds URLs from the request's Host or
// X-Forwarded-Host header: it requests the target and a few crawled pages
// (account recovery pages first) with a forged host name, and reports a
// header whose value comes back in a link or redirect. Behind a cache, a
// reflected host poisons pages for everyone; in password-reset mail, it
// sends the reset link (and its token) to the attacker's host.
type HostHeader struct{}

func (HostHeader) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.host-header",
		Name: "Host header injection",
		Description: "Requests pages with a forged Host and X-Forwarded-Host, and reports a header whose value " +
			"the site writes into links or redirects.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"headers", "injection"},
		Rules:         []string{ruleHostHeader},
	}
}

func (HostHeader) Run(ctx context.Context, env *engine.Env) error {
	urls := hostHeaderPages(env)
	for _, header := range []string{"Host", "X-Forwarded-Host"} {
		var first *httpx.Exchange
		var where, host string
		hits := 0
		for _, u := range urls {
			if err := ctx.Err(); err != nil {
				return err
			}
			forged := inject.Letters(10) + ".example.net"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				continue
			}
			if header == "Host" {
				req.Host = forged
			} else {
				req.Header.Set(header, forged)
			}
			ex, err := env.HTTP.Do(req)
			if err != nil {
				continue
			}
			w := reflectedHost(ex, forged)
			if w == "" {
				continue
			}
			hits++
			if first == nil {
				first, where, host = ex, w, forged
			}
		}
		if first == nil {
			continue
		}
		ev := first.Evidence()
		ev.Payload = header + ": " + host
		ev.Highlight = host
		ev.Data = map[string]string{"header": header, "reflected_in": where, "pages": strconv.Itoa(hits)}
		env.Emit(finding.Finding{RuleID: ruleHostHeader, Confidence: finding.ConfidenceCertain,
			Location: location(first), Key: header, Evidence: ev})
	}
	return nil
}

// reflectedHost says where the forged host came back: "redirect" (the
// Location header), "link" (a URL in the body), or "".
func reflectedHost(ex *httpx.Exchange, host string) string {
	if strings.Contains(ex.Response.Header.Get("Location"), "//"+host) {
		return "redirect"
	}
	if strings.Contains(string(ex.Body), "//"+host) {
		return "link"
	}
	return ""
}

// hostHeaderPages returns the target, then crawled HTML pages that look
// like account recovery, then others, up to maxHostHeaderPages.
func hostHeaderPages(env *engine.Env) []string {
	out := []string{env.Target.String()}
	seen := map[string]bool{env.Target.String(): true}
	var account, other []string
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL.String()
		if seen[u] || ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 || !isHTML(ex) {
			continue
		}
		seen[u] = true
		if accountPage.MatchString(ex.Request.URL.Path) {
			account = append(account, u)
		} else {
			other = append(other, u)
		}
	}
	for _, u := range append(account, other...) {
		if len(out) >= maxHostHeaderPages {
			break
		}
		out = append(out, u)
	}
	return out
}
