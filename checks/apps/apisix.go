package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(APISIX{}) }

const ruleAPISIXKey = "app.apisix.cve-2020-13945" //nolint:gosec // a rule ID, not a credential

// apisixKeys are the Admin API keys APISIX's conf/config-default.yaml ships
// (before 3.0), used where config.yaml sets none.
var apisixKeys = []struct{ key, role string }{
	{"edd1c9f034335f136f87ad84b625c8f1", "admin"},
	{"4054f7cf07e344346cd3f287985e76a2", "viewer"},
}

// APISIX checks Apache APISIX's Admin API for CVE-2020-13945 (the default
// keys, before 3.0 where the configuration doesn't replace them): with
// the admin key, anyone who reaches the Admin API changes the gateway's
// routes, and through the serverless plugins runs Lua (code) on it.
//
// It asks the Admin API for the routes list, without a key (refused, by
// a server naming itself APISIX) and with each default key: listed with
// one, it's in use. GET requests only. Validated on 2.11.0 with the
// default keys and with a key of its own in test/labs/apisix.
type APISIX struct{}

func (APISIX) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.apisix",
		Name: "Apache APISIX Admin API default key (CVE-2020-13945)",
		Description: "On APISIX, lists the Admin API's routes with the default admin and viewer keys: listed with one " +
			"(and refused without), the key is in use. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "apisix", "auth", "default-credentials"},
		Rules:         []string{ruleAPISIXKey},
	}
}

func (APISIX) Run(ctx context.Context, env *engine.Env) error {
	routes := env.Target.ResolveReference(&url.URL{Path: "/apisix/admin/routes"}).String()
	// APISIX names itself in every response (its root is often a 404,
	// which the collected pages leave out): ask the Admin API directly.
	noKey, err := env.HTTP.Get(ctx, routes)
	if err != nil || !strings.HasPrefix(noKey.Response.Header.Get("Server"), "APISIX") ||
		noKey.Response.StatusCode == http.StatusOK || noKey.Response.StatusCode == http.StatusNotFound {
		return nil // not APISIX, open without a key, or no Admin API here
	}
	for _, k := range apisixKeys {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, routes, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("X-API-KEY", k.key)
		ex, err := env.HTTP.Do(req)
		// The routes: {"node": ...} on 2.x, {"list": ...} on 3.x.
		if err != nil || ex.Response.StatusCode != http.StatusOK ||
			(!strings.Contains(string(ex.Body), `"node"`) && !strings.Contains(string(ex.Body), `"list"`)) {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = "X-API-KEY: " + k.key
		ev.Highlight = "X-API-KEY"
		ev.Data = map[string]string{"key": k.key, "role": k.role,
			"shown": "the Admin API listed the routes with the default " + k.role + " key, and refused a request without one"}
		env.Emit(finding.Finding{RuleID: ruleAPISIXKey, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: routes, Method: http.MethodGet, Parameter: "X-API-KEY", ParameterIn: "header"},
			Evidence: ev})
		return nil
	}
	return nil
}
