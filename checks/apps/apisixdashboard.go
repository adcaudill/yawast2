package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(APISIXDashboard{}) }

const ruleAPISIXDashboard = "app.apisix-dashboard.cve-2021-45232"

// APISIXDashboard checks Apache APISIX Dashboard for CVE-2021-45232
// (before 2.10.1): the Manager API's /apisix/admin/migrate/export and
// /import are routed around its authentication, so anyone reads the
// gateway's whole configuration (consumers' credentials included), and
// imports routes running Lua (code) on the gateway.
//
// It reads /apisix/admin/tool/version, which names the dashboard and its
// version (open by design); where that doesn't rule it out, it asks for
// /apisix/admin/routes (refused without a token) and the export: the
// configuration exported is the finding. Only the export's section names
// are kept. GET requests only. Validated on 2.9.0 and 2.10.1 in
// test/labs/apisix-dashboard.
type APISIXDashboard struct{}

func (APISIXDashboard) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.apisix-dashboard",
		Name: "Apache APISIX Dashboard authentication bypass (CVE-2021-45232)",
		Description: "On APISIX Dashboard (its version endpoint), asks for the Manager API's configuration export without " +
			"a token, after a route list is refused: an export means the configuration can be read, and imported. " +
			"GET requests only; only the export's section names are kept.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "apisix", "auth", "rce"},
		Rules:         []string{ruleAPISIXDashboard},
	}
}

func (APISIXDashboard) Run(ctx context.Context, env *engine.Env) error {
	vx, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/apisix/admin/tool/version"}).String())
	if err != nil || vx.Response.StatusCode != http.StatusOK {
		return nil
	}
	var v struct {
		Data struct {
			Version    string `json:"version"`
			CommitHash string `json:"commit_hash"`
		} `json:"data"`
	}
	if json.Unmarshal(vx.Body, &v) != nil || v.Data.Version == "" || v.Data.CommitHash == "" {
		return nil // not the dashboard
	}
	if pv, ok := versions.ParseVersion(v.Data.Version); ok {
		fixed, _ := versions.ParseVersion("2.10.1")
		if versions.Compare(pv, fixed) >= 0 {
			env.Note("APISIX Dashboard " + v.Data.Version + " is 2.10.1 or later: CVE-2021-45232 not tried")
			return nil
		}
	}
	routes, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/apisix/admin/routes"}).String())
	if err != nil || routes.Response.StatusCode == http.StatusOK {
		return nil // open anyway: not a bypass
	}
	export := env.Target.ResolveReference(&url.URL{Path: "/apisix/admin/migrate/export"}).String()
	ex, err := env.HTTP.Get(ctx, export)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	// The export is the configuration as JSON, then a checksum.
	i := bytes.LastIndexByte(ex.Body, '}')
	var cfg map[string]json.RawMessage
	if i < 0 || json.Unmarshal(ex.Body[:i+1], &cfg) != nil || cfg["Routes"] == nil {
		return nil
	}
	var sections []string
	for k := range cfg {
		sections = append(sections, k)
	}
	sort.Strings(sections)
	ev := ex.Evidence()
	if ev.Response != nil {
		ev.Response.Body = "" // the gateway's configuration: kept out of the report
	}
	ev.Highlight = `"Routes"`
	ev.Data = map[string]string{"version": v.Data.Version, "sections": strings.Join(sections, ", "),
		"shown": "the configuration was exported without a token, while the route list was refused (" +
			routes.Response.Status + ")"}
	env.Emit(finding.Finding{RuleID: ruleAPISIXDashboard, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: export, Method: http.MethodGet}, Evidence: ev})
	return nil
}
