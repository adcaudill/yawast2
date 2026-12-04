// Package web contains passive checks of HTTP responses.
package web

import (
	"context"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Headers{}) }

const (
	ruleHSTSMissing   = "http.headers.hsts.missing"
	rulePoweredBy     = "http.headers.x-powered-by.disclosure"
	ruleServerVersion = "http.headers.server.version-disclosure"
)

var versionPattern = regexp.MustCompile(`\d+\.\d+`)

// Headers inspects security-relevant response headers on the target.
type Headers struct{}

func (Headers) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.headers",
		Name:          "Response headers",
		Description:   "Checks responses for a missing HSTS header and for technology disclosure headers.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"headers"},
		Rules:         []string{ruleHSTSMissing, rulePoweredBy, ruleServerVersion},
	}
}

func (Headers) Run(_ context.Context, env *engine.Env) error {
	root, ok := engine.Get(env.KB, facts.Root)
	if !ok {
		return nil
	}
	h := root.Response.Header
	loc := finding.Location{URL: root.Request.URL.String(), Method: root.Request.Method}

	if strings.EqualFold(root.Request.URL.Scheme, "https") && h.Get("Strict-Transport-Security") == "" {
		env.Emit(finding.Finding{
			RuleID:     ruleHSTSMissing,
			Confidence: finding.ConfidenceCertain,
			Location:   loc,
			Evidence:   root.Evidence(),
		})
	}

	// Disclosure headers are checked on every collected page (including
	// discovered files), reporting each distinct value once.
	pages := engine.Slice(env.KB, facts.Pages)
	if len(pages) == 0 {
		pages = []*httpx.Exchange{root}
	}
	seen := map[string]bool{}
	for _, ex := range pages {
		for _, d := range []struct {
			rule, header string
			match        func(string) bool
		}{
			{rulePoweredBy, "X-Powered-By", func(v string) bool { return v != "" }},
			{ruleServerVersion, "Server", versionPattern.MatchString},
		} {
			v := ex.Response.Header.Get(d.header)
			if !d.match(v) || seen[d.rule+"|"+v] {
				continue
			}
			seen[d.rule+"|"+v] = true
			ev := ex.Evidence()
			ev.Highlight = d.header + ": " + v
			env.Emit(finding.Finding{
				RuleID:     d.rule,
				Confidence: finding.ConfidenceCertain,
				Location:   finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
				Key:        v,
				Evidence:   ev,
			})
		}
	}
	return nil
}
