package recon

import (
	"context"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Stack{}) }

// Stack records the technology stack the scan identified, with the evidence
// for each part: the profile checks use to skip probes that cannot apply
// (internal/stack). It sends no requests.
type Stack struct{}

func (Stack) Meta() engine.Meta {
	return engine.Meta{
		ID:            "recon.stack",
		Name:          "Technology stack",
		Description:   "Records the identified stack (server, OS, language, framework, database, CDN) and its evidence.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"recon"},
		Observes:      []string{"stack"},
	}
}

func (Stack) Run(_ context.Context, env *engine.Env) error {
	p := stack.Of(env)
	data := map[string]string{}
	var items []string
	for _, dim := range stack.Dimensions {
		var names []string
		for _, v := range p.Values(dim) {
			names = append(names, v.Name+" ("+v.Confidence.String()+")")
			for _, e := range v.Evidence {
				items = append(items, dim+" "+v.Name+": "+e.Signal)
			}
		}
		if len(names) > 0 {
			data[dim] = strings.Join(names, ", ")
		}
	}
	if vs := p.Versions(); len(vs) > 0 {
		data["versions"] = strings.Join(vs, "; ")
	}
	if p.Disabled {
		data["filtering"] = "off (--stack off)"
	}
	if len(data) == 0 {
		return nil
	}
	env.Observe(finding.Observation{Kind: "stack", Subject: env.Target.String(), Value: p.Summary(), Items: items, Data: data})
	return nil
}
