package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Kestra{}) }

const ruleKestraAuth = "app.kestra.cve-2026-49869"

// Kestra checks Kestra OSS for CVE-2026-49869 (before 1.0.45 and 1.3.21):
// its AuthenticationFilter lets through any path that ends in /configs,
// meant for the public /api/v1/configs, so anyone creates and runs a flow
// named configs (PUT /api/v1/main/flows/{namespace}/configs, then POST
// /api/v1/main/executions/{namespace}/configs), and runs commands.
// Exploited in the wild.
//
// On Kestra (its public /api/v1/configs, which names it and its version),
// where the API asks for credentials (flows/search answers 401), it asks
// for a flow named configs in a random namespace without credentials: the
// API's own 404 where fixed releases answer 401 is the finding. A read of
// nothing; no flow is created.
type Kestra struct{}

func (Kestra) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.kestra",
		Name: "Kestra authentication bypass by /configs (CVE-2026-49869)",
		Description: "On Kestra with Basic Auth, asks for a flow named configs without credentials: answered by the API (404, " +
			"not 401) means anyone creates and runs flows past the filter. Nothing is created.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "kestra", "auth", "rce"},
		Rules:         []string{ruleKestraAuth},
	}
}

func (Kestra) Run(ctx context.Context, env *engine.Env) error {
	cfg, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/v1/configs"}).String())
	if err != nil || cfg.Response.StatusCode != http.StatusOK {
		return nil
	}
	var v struct {
		Version string `json:"version"`
		Edition string `json:"edition"`
	}
	if json.Unmarshal(cfg.Body, &v) != nil || v.Version == "" || v.Edition == "" {
		return nil
	}
	search, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/v1/main/flows/search"}).String())
	if err != nil || search.Response.StatusCode != http.StatusUnauthorized {
		return nil // the API answers without credentials: nothing to bypass
	}
	ns := "yawast" + strings.ToLower(inject.Letters(8))
	u := env.Target.ResolveReference(&url.URL{Path: "/api/v1/main/flows/" + ns + "/configs"}).String()
	ex, err := env.HTTP.Get(ctx, u)
	if err != nil || ex.Response.StatusCode != http.StatusNotFound {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "GET /api/v1/main/flows/" + ns + "/configs"
	ev.Data = map[string]string{"version": v.Version, "edition": v.Edition, "control": "/api/v1/main/flows/search answered 401",
		"shown": "the flow API answered a request without credentials (404: no such flow) because the path ends in /configs, " +
			"where the rest of the API asks for credentials: anyone creates a flow named configs and runs it"}
	ev.Related = append(ev.Related, search.Exchange("The API asking for credentials"))
	env.Emit(finding.Finding{RuleID: ruleKestraAuth, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
	return nil
}
