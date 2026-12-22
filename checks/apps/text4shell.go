package apps

import (
	"context"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Text4Shell{}) }

const ruleText4Shell = "app.commons-text.cve-2022-42889"

// Text4Shell checks for Apache Commons Text's interpolation (CVE-2022-42889):
// StringSubstitutor.createInterpolator() in 1.5 to 1.9 expands ${script:},
// ${dns:}, and ${url:} lookups in the text it's given, so an application
// that interpolates user input runs scripts and makes requests for anyone.
// The check sends ${url:UTF-8:http://<host>/} with an out-of-band host in
// each input, where the stack shows Java, and reports the server fetching
// the host (looking it up only: firm). It never sends ${script:}. It needs
// --oob; without it, it sends nothing.
type Text4Shell struct{}

func (Text4Shell) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.text4shell",
		Name: "Apache Commons Text interpolation (Text4Shell, CVE-2022-42889)",
		Description: "Sends ${url:UTF-8:http://<host>/} in each input where the stack shows Java, and reports the server " +
			"fetching or looking up the out-of-band host (needs --oob). No script lookup is sent.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Shows(stack.Language, "java")},
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"apps", "java", "rce", "oob"},
		Rules:         []string{ruleText4Shell},
	}
}

func (Text4Shell) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.OOB == nil {
		return nil
	}
	for ctx, p := range facts.EachPoint(ctx, env) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !env.AllowsPoint(p) {
			continue
		}
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{
				RuleID: ruleText4Shell, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
				Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"lookup": "url"}),
			}, true
		})
		if !ok {
			return nil
		}
		payload = "${url:UTF-8:http://" + host + "/}"
		req, err := p.Build(ctx, payload, inject.Replace)
		if err != nil {
			continue
		}
		if ex, err := env.HTTP.Do(req); err == nil {
			sent.Sent(ex)
		}
	}
	return nil
}
