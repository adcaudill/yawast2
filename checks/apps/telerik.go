package apps

import (
	"context"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Telerik{}) }

const ruleTelerikRAU = "app.telerik.async-upload"

// Telerik checks sites that load Telerik UI for ASP.NET AJAX scripts
// (Telerik.Web.UI.WebResource.axd) for the RadAsyncUpload handler, the
// entry point of CVE-2019-18935 and related flaws. It only asks the handler
// whether it is registered.
type Telerik struct{}

func (Telerik) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.telerik",
		Name: "Telerik UI for ASP.NET AJAX",
		Description: "On sites loading Telerik.Web.UI.WebResource.axd, checks whether the RadAsyncUpload " +
			"handler is enabled.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "aspnet")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "aspnet", "telerik"},
		Rules:         []string{ruleTelerikRAU},
		Observes:      []string{"technology"},
	}
}

func (Telerik) Run(ctx context.Context, env *engine.Env) error {
	tried := map[string]bool{}
	for _, page := range pages(env) {
		if !isHTML(page) {
			continue
		}
		for _, r := range htmlx.Resources(page.Request.URL, page.Body) {
			u := r.URL
			if r.Tag != "script" || !sameOrigin(env.Target, u) ||
				!strings.HasSuffix(strings.ToLower(u.Path), "/telerik.web.ui.webresource.axd") || tried[u.Path] {
				continue
			}
			tried[u.Path] = true
			env.Observe(finding.Observation{Kind: "technology", Subject: "Telerik UI for ASP.NET AJAX",
				Data: map[string]string{"category": "library", "source": "Telerik.Web.UI.WebResource.axd script",
					"url": page.Request.URL.String()}})
			probe := *u
			probe.RawQuery, probe.Fragment = "type=rau", ""
			ex, err := env.HTTP.Get(ctx, probe.String())
			if err != nil {
				continue
			}
			// Telerik's own (misspelled) confirmation message.
			for _, msg := range []string{"RadAsyncUpload handler is registered succesfully", //nolint:misspell // Telerik's text
				"RadAsyncUpload handler is registered successfully"} {
				if strings.Contains(string(ex.Body), msg) {
					emit(env, ruleTelerikRAU, ex, finding.ConfidenceCertain, msg,
						map[string]string{"page": page.Request.URL.String()})
					return nil
				}
			}
		}
	}
	return nil
}
