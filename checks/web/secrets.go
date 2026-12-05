package web

import (
	"context"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/secrets"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Secrets{}) }

const (
	ruleSecret = "http.content.secret"
	ruleAPIKey = "http.content.api-key"
)

// Secrets looks for credentials in everything the scan collected: crawled
// pages, discovered files, and the site's own scripts. Each credential is
// reported once, at the first response that has it, with its value masked.
// Pages another check already reported (an exposed .env or credentials
// file) are skipped, as that finding says more.
type Secrets struct{}

func (Secrets) Meta() engine.Meta {
	return engine.Meta{
		ID:   "content.secrets",
		Name: "Secrets in responses",
		Description: "Finds credentials in collected pages and scripts: private keys, cloud and SaaS API tokens, " +
			"webhooks, and connection strings with passwords.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"content", "disclosure"},
		Rules:         []string{ruleSecret, ruleAPIKey},
	}
}

func (Secrets) Run(ctx context.Context, env *engine.Env) error {
	type hit struct {
		m     secrets.Match
		ex    *httpx.Exchange
		count int
	}
	var order []string
	hits := map[string]*hit{}
	seen := map[string]bool{}
	pages := facts.SortedPages(env.KB)
	for i, ex := range append(pages, engine.Slice(env.KB, facts.Scripts)...) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := ex.Request.URL.String()
		// A page another check reported (an exposed .env file) is skipped;
		// scripts and source maps are not, as their findings (a vulnerable
		// library, a published map) are about something else.
		if seen[u] || ex.Response.StatusCode >= 400 || (i < len(pages) && env.Reported(ex.Request.URL)) {
			continue
		}
		seen[u] = true
		for _, m := range secrets.Find(ex.Body) {
			if h, ok := hits[m.Value]; ok {
				h.count++
				continue
			}
			hits[m.Value] = &hit{m: m, ex: ex, count: 1}
			order = append(order, m.Value)
		}
	}
	for _, v := range order {
		h := hits[v]
		rule := ruleSecret
		if h.m.Kind == secrets.Key {
			rule = ruleAPIKey
		}
		masked := secrets.Mask(h.m)
		ev := h.ex.Evidence()
		if ev.Response != nil { // the body holds the credentials: mask them there too
			for _, other := range order {
				ev.Response.Body = strings.ReplaceAll(ev.Response.Body, other, secrets.Mask(hits[other].m))
			}
		}
		ev.Highlight = masked
		ev.Data = map[string]string{"type": h.m.Type, "value": masked}
		if h.count > 1 {
			ev.Data["responses"] = strconv.Itoa(h.count)
		}
		env.Emit(finding.Finding{
			RuleID: rule, Confidence: finding.ConfidenceFirm, Location: location(h.ex),
			Key: h.m.Type + " " + masked, Evidence: ev,
		})
	}
	return nil
}
