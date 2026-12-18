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
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JoomlaAPI{}) }

const ruleJoomlaConfig = "app.joomla.cve-2023-23752"

// joomlaSecrets are the configuration settings whose names the finding
// lists when exposed: what an attacker reads first.
var joomlaSecrets = map[string]bool{"user": true, "password": true, "db": true, "host": true, "secret": true,
	"smtpuser": true, "smtppass": true, "smtphost": true}

// JoomlaAPI checks Joomla 4 for CVE-2023-23752 (4.0.0 to 4.2.7): the web
// services API skips its access checks when a request adds public=true,
// so /api/index.php/v1/config/application?public=true lists the site's
// configuration (the database's host, user, and password, the site's
// secret) to anyone. Exploited widely.
//
// On Joomla (its generator meta tag, or /administrator/ links), it asks
// for that URL: the configuration's settings in the answer are the
// finding. Only their names are kept, never the values. One GET request.
// Validated on 4.2.7 and 4.2.8 in test/labs/joomla.
type JoomlaAPI struct{}

func (JoomlaAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.joomla-api",
		Name: "Joomla API information disclosure (CVE-2023-23752)",
		Description: "On Joomla, asks the web services API for /v1/config/application?public=true: the site's " +
			"configuration (database credentials included) in the answer is the finding. Only the settings' names are " +
			"kept. One GET request.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "joomla", "php", "disclosure"},
		Rules:         []string{ruleJoomlaConfig},
	}
}

func (JoomlaAPI) Run(ctx context.Context, env *engine.Env) error {
	joomla := false
	for _, ex := range pages(env) {
		if bytes.Contains(ex.Body, []byte(`content="Joomla!`)) || bytes.Contains(ex.Body, []byte("/media/system/js/")) {
			joomla = true
			break
		}
	}
	if !joomla {
		return nil
	}
	api := env.Target.ResolveReference(&url.URL{Path: "/api/index.php/v1/config/application", RawQuery: "public=true"}).String()
	ex, err := env.HTTP.Get(ctx, api)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var r struct {
		Data []struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(ex.Body, &r) != nil {
		return nil
	}
	var exposed []string
	for _, d := range r.Data {
		for k := range d.Attributes {
			if joomlaSecrets[k] {
				exposed = append(exposed, k)
			}
		}
	}
	if len(exposed) == 0 {
		return nil
	}
	sort.Strings(exposed)
	ev := ex.Evidence()
	if ev.Response != nil {
		ev.Response.Body = "" // the site's configuration: kept out of the report
	}
	ev.Payload = "public=true"
	ev.Highlight = `"` + exposed[0] + `"`
	ev.Data = map[string]string{"settings": strings.Join(exposed, ", "),
		"shown": "the web services API listed the site's configuration to an anonymous request with public=true " +
			"(values not kept)"}
	env.Emit(finding.Finding{RuleID: ruleJoomlaConfig, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: api, Method: http.MethodGet, Parameter: "public", ParameterIn: "query"},
		Evidence: ev})
	return nil
}
