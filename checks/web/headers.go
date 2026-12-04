// Package web contains passive checks of HTTP responses.
package web

import (
	"context"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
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
		Description:   "Checks the target's response for missing security headers and technology disclosure.",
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

	if v := h.Get("X-Powered-By"); v != "" {
		ev := root.Evidence()
		ev.Highlight = "X-Powered-By: " + v
		env.Emit(finding.Finding{
			RuleID:     rulePoweredBy,
			Confidence: finding.ConfidenceCertain,
			Location:   loc,
			Evidence:   ev,
		})
	}

	if v := h.Get("Server"); versionPattern.MatchString(v) {
		ev := root.Evidence()
		ev.Highlight = "Server: " + v
		env.Emit(finding.Finding{
			RuleID:     ruleServerVersion,
			Confidence: finding.ConfidenceCertain,
			Location:   loc,
			Evidence:   ev,
		})
	}
	return nil
}
