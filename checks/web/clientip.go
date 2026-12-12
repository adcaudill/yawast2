package web

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ClientIP{}) }

const ruleClientIPSpoofable = "http.client-ip.spoofable"

// maxClientIPPages bounds the pages asked with client-address headers.
const maxClientIPPages = 25

// clientIPHeaders are the headers proxies pass the client's address in;
// each gets an address of its own, so the one shown names the header.
var clientIPHeaders = []string{"X-Forwarded-For", "X-Real-IP", "Client-IP", "True-Client-IP", "X-Client-IP",
	"X-Cluster-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP", "Forwarded"}

// ClientIP finds an application that takes the client's address from a
// header the client can send: a page that shows an address is asked for
// again with a different address (from the range reserved for
// documentation, 198.51.100.0/24) in each such header, and one that then
// shows one of them trusts that header. What it logs, rate-limits, and
// allows by address, anyone can set.
//
// A page that shows more than two of them echoes the request's headers
// (phpinfo(), a debug page) rather than taking an address from one.
//
// The pages asked are the target, the site's error page for a missing
// path, and the crawled pages that show an IPv4 address (a page that shows
// none can't show ours), at most 25; one request each.
type ClientIP struct{}

func (ClientIP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.client-ip",
		Name: "Client address taken from a header",
		Description: "Asks pages that show an address again with a made-up address in each header proxies pass " +
			"the client's address in (X-Forwarded-For, X-Real-IP, ...), and reports one that shows it.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"access-control", "headers"},
		Rules:         []string{ruleClientIPSpoofable},
	}
}

func (ClientIP) Run(ctx context.Context, env *engine.Env) error {
	var targets []string
	seen := map[string]bool{}
	add := func(u string) {
		if !seen[u] && len(targets) < maxClientIPPages {
			seen[u] = true
			targets = append(targets, u)
		}
	}
	add(env.Target.String())
	missing := *env.Target
	missing.Path, missing.RawQuery = "/yw"+strings.ToLower(inject.Letters(10)), ""
	add(missing.String())
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method == http.MethodGet && ipv4.Match(ex.Body) {
			add(ex.Request.URL.String())
		}
	}
	for _, u := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		addr := map[string]string{}
		base := 10 + inject.Number(0, 100)
		for i, h := range clientIPHeaders {
			ip := fmt.Sprintf("198.51.100.%d", base+i)
			addr[h] = ip
			if h == "Forwarded" {
				req.Header.Set(h, "for="+ip)
			} else {
				req.Header.Set(h, ip)
			}
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		var shown []string
		for _, h := range clientIPHeaders {
			if ip := addr[h]; containsIP(ex.Body, ip) {
				shown = append(shown, h)
			}
		}
		// More than two: the page shows the request's headers (phpinfo(),
		// a debug page), not the one address the application takes.
		if len(shown) == 0 || len(shown) > 2 {
			continue
		}
		// The page without the headers shows none of them (it isn't a page
		// that happens to hold such an address).
		plain, err := env.HTTP.Get(ctx, u)
		if err != nil {
			continue
		}
		for _, h := range shown {
			if containsIP(plain.Body, addr[h]) {
				shown = nil
				break
			}
		}
		if len(shown) == 0 {
			continue
		}
		sort.Strings(shown)
		ev := ex.Evidence()
		ev.Highlight = addr[shown[0]]
		ev.Data = map[string]string{"headers": strings.Join(shown, ", "), "address": addr[shown[0]]}
		env.Emit(finding.Finding{
			RuleID: ruleClientIPSpoofable, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: u, Method: http.MethodGet, Parameter: shown[0], ParameterIn: "header"},
			Evidence: ev,
		})
		return nil // one is enough: the application's, not the page's
	}
	return nil
}

// containsIP reports whether body shows ip as an address (not as part of a
// longer number).
func containsIP(body []byte, ip string) bool {
	for i := 0; ; {
		j := bytes.Index(body[i:], []byte(ip))
		if j < 0 {
			return false
		}
		end := i + j + len(ip)
		if end >= len(body) || body[end] < '0' || body[end] > '9' {
			return true
		}
		i = end
	}
}

// ipv4 is an IPv4 address in a page.
var ipv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
