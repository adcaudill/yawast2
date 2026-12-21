package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GrafanaSnapshot{}) }

const ruleGrafanaSnapshot = "app.grafana.cve-2021-39226"

// GrafanaSnapshot checks Grafana for CVE-2021-39226 (before 7.5.11 and
// 8.1.6): the snapshot routes read their key from the path, and the
// route's own placeholder, /api/snapshots/:key taken literally, matches
// the first snapshot, so anyone reads it without a login (and
// /api/snapshots-delete/:deleteKey deletes it). Exploited in the wild.
//
// On Grafana, it asks /api/snapshots/:key and, for a control, a random
// key: a snapshot answered for the placeholder and not for the random key
// is the finding. A read; the delete route is never asked. A Grafana with
// no snapshot shows nothing either way.
type GrafanaSnapshot struct{}

func (GrafanaSnapshot) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.grafana-snapshot",
		Name: "Grafana snapshots without a login (CVE-2021-39226)",
		Description: "On Grafana, asks /api/snapshots/:key (the route's placeholder taken literally) and a random key: a snapshot " +
			"answered for the placeholder alone means anyone reads, and deletes, the site's snapshots. A read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "grafana", "auth", "disclosure"},
		Rules:         []string{ruleGrafanaSnapshot},
	}
}

func (GrafanaSnapshot) Run(ctx context.Context, env *engine.Env) error {
	base := grafanaBase(ctx, env)
	if base == nil {
		return nil
	}
	snapshot := func(key string) (bool, string) {
		u := base.ResolveReference(&url.URL{Path: "api/snapshots/" + key}).String()
		ex, err := env.HTTP.Get(ctx, u)
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			return false, ""
		}
		var s struct {
			Meta struct {
				IsSnapshot bool   `json:"isSnapshot"`
				Created    string `json:"created"`
			} `json:"meta"`
			Dashboard struct {
				Title string `json:"title"`
			} `json:"dashboard"`
		}
		if json.Unmarshal(ex.Body, &s) != nil || !s.Meta.IsSnapshot {
			return false, ""
		}
		return true, s.Dashboard.Title
	}
	if ok, _ := snapshot(inject.Token(32)); ok {
		return nil // any key answers: not this
	}
	ok, title := snapshot(":key")
	if !ok {
		return nil
	}
	endpoint := base.ResolveReference(&url.URL{Path: "api/snapshots/:key"}).String()
	ex, err := env.HTTP.Get(ctx, endpoint)
	if err != nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "GET /api/snapshots/:key"
	ev.Highlight = `"isSnapshot":true`
	ev.Data = map[string]string{"title": title, "shown": "the snapshot route's placeholder, taken literally, answered the " +
		"site's first snapshot without a login (a random key answered none): anyone reads the snapshots, and deletes them " +
		"through /api/snapshots-delete/:deleteKey (not asked)"}
	env.Emit(finding.Finding{RuleID: ruleGrafanaSnapshot, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodGet}, Evidence: ev})
	return nil
}
