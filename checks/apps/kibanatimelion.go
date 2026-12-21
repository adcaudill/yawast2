package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(KibanaTimelion{}) }

const ruleKibanaTimelion = "app.kibana.cve-2019-7609"

// KibanaTimelion checks Kibana for CVE-2019-7609 (before 5.6.15 and
// 6.6.1): Timelion's props() sets the path it's given with lodash, through
// __proto__, so anyone who can run a Timelion expression pollutes the
// Kibana process's Object.prototype, and the environment of the next child
// process it starts (Canvas's) runs their code. Exploited widely.
//
// The proof can't be shown without harm: any __proto__ write pollutes the
// running Kibana until it restarts, and a polluted marker shows through no
// API. So it reads the version from /api/status (Kibana answers it without
// credentials) and, below 5.6.15 or 6.6.1, runs a harmless Timelion
// expression (.es(*)) to confirm Timelion answers: both are the finding
// (firm).
type KibanaTimelion struct{}

func (KibanaTimelion) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.kibana-timelion",
		Name: "Kibana Timelion prototype pollution (CVE-2019-7609)",
		Description: "Reads Kibana's version from /api/status and, before 5.6.15 or 6.6.1, runs a harmless Timelion expression: " +
			"Timelion answering means anyone pollutes the Kibana process and runs code (firm: the release).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "kibana", "elastic", "rce"},
		Rules:         []string{ruleKibanaTimelion},
	}
}

func (KibanaTimelion) Run(ctx context.Context, env *engine.Env) error {
	st, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/status"}).String())
	if err != nil || st.Response.StatusCode != http.StatusOK {
		return nil
	}
	var s struct {
		Name    string `json:"name"`
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if json.Unmarshal(st.Body, &s) != nil || s.Version.Number == "" || st.Response.Header.Get("kbn-name") == "" && s.Name == "" {
		return nil
	}
	v, ok := versions.ParseVersion(s.Version.Number)
	if !ok {
		return nil
	}
	fixed := "6.6.1"
	if strings.HasPrefix(s.Version.Number, "5.") {
		fixed = "5.6.15"
	}
	if f, _ := versions.ParseVersion(fixed); versions.Compare(v, f) >= 0 || !strings.HasPrefix(s.Version.Number, "5.") &&
		!strings.HasPrefix(s.Version.Number, "6.") {
		return nil
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/timelion/run"}).String()
	const body = `{"sheet":[".es(*)"],"time":{"from":"now-1m","to":"now","interval":"auto","timezone":"UTC"}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("kbn-xsrf", "true")
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(string(ex.Body), `"sheet"`) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = body
	ev.Data = map[string]string{"version": s.Version.Number, "fixed": fixed, "shown": "Kibana " + s.Version.Number + " (before " +
		fixed + ") ran a Timelion expression for yawast: its props() writes through __proto__ (not tried: it would pollute " +
		"the running Kibana until it restarts)"}
	env.Emit(finding.Finding{RuleID: ruleKibanaTimelion, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
	return nil
}
