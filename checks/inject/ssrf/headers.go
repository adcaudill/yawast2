package ssrf

import (
	"context"
	"net/http"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// maxHeaderPages bounds the pages whose headers carry out-of-band hosts.
const maxHeaderPages = 3

// ssrfHeaders are headers servers and the services behind them fetch or
// look up: the referring page (analytics, link checkers), the client's
// address and host as a proxy forwards them, and the WAP profile, which
// mobile gateways fetch. Each value is a URL or a host, as the header
// takes it.
var ssrfHeaders = []struct {
	name  string
	value func(host string) string
}{
	{"Referer", func(h string) string { return "http://" + h + "/" }},
	{"X-Forwarded-For", func(h string) string { return h }},
	{"X-Forwarded-Host", func(h string) string { return h }},
	{"X-Real-IP", func(h string) string { return h }},
	{"True-Client-IP", func(h string) string { return h }},
	{"X-Client-IP", func(h string) string { return h }},
	{"Forwarded", func(h string) string { return "for=" + h + ";host=" + h }},
	{"X-Wap-Profile", func(h string) string { return "http://" + h + "/wap.xml" }},
}

// headerProbes sends, on the target and a few crawled pages, each header
// with an out-of-band host of its own, and reports the server (or what's
// behind it) looking the host up or connecting to it.
func headerProbes(ctx context.Context, env *engine.Env) {
	urls := []string{env.Target.String()}
	seen := map[string]bool{env.Target.Path: true}
	for _, ex := range facts.SortedPages(env.KB) {
		if len(urls) >= maxHeaderPages {
			break
		}
		if ex.Request.Method == http.MethodGet && ex.Response.StatusCode < 500 && !seen[ex.Request.URL.Path] {
			seen[ex.Request.URL.Path] = true
			urls = append(urls, ex.Request.URL.String())
		}
	}
	// A header the server fetches on one page it fetches on all: each is
	// reported once.
	var mu sync.Mutex
	reported := map[string]bool{}
	for _, u := range urls {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		sent := &inject.OOBProbe{}
		for _, h := range ssrfHeaders {
			var payload string
			host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
				mu.Lock()
				defer mu.Unlock()
				if reported[h.name] {
					return finding.Finding{}, false
				}
				reported[h.name] = true
				return finding.Finding{
					RuleID: rule, Confidence: inject.OOBConfidence(is),
					Location: finding.Location{URL: u, Method: http.MethodGet, Parameter: h.name, ParameterIn: string(inject.LocHeader)},
					Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"form": "header"}),
				}, true
			})
			if !ok {
				return
			}
			payload = h.name + ": " + h.value(host)
			req.Header.Set(h.name, h.value(host))
		}
		if ex, err := env.HTTP.Do(req); err == nil {
			sent.Sent(ex)
		}
	}
}
