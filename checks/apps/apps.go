// Package apps contains checks for specific server products and
// applications (ASP.NET, Telerik UI, Ruby on Rails, WordPress). Each runs
// only when the collected pages show signs of its product, so scans of
// other sites send none of their requests.
package apps

import (
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// pages returns the target's collected responses, the target first.
func pages(env *engine.Env) []*httpx.Exchange {
	var out []*httpx.Exchange
	for _, ex := range facts.SortedPages(env.KB) {
		if sameOrigin(env.Target, ex.Request.URL) {
			out = append(out, ex)
		}
	}
	return out
}

func isHTML(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html")
}

func emit(env *engine.Env, rule string, ex *httpx.Exchange, conf finding.Confidence, highlight string, data map[string]string) {
	ev := ex.Evidence()
	ev.Highlight = highlight
	ev.Data = data
	env.Emit(finding.Finding{
		RuleID:     rule,
		Confidence: conf,
		Location:   finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
		Evidence:   ev,
	})
}
