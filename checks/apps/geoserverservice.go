package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GeoServerService{}) }

const ruleGeoServerService = "app.geoserver.cve-2026-129243"

// GeoServerService checks GeoServer for CVE-2026-129243 (before 2.27.7,
// 2.28.6 and 3.0.2): its service security matches the service's name as
// given, while the dispatcher strips a prefix (service=x/WFS), so anyone
// gets past the rules that keep operations to administrators: as it ships,
// WFS's CreateStoredQuery and DropStoredQuery, the first step of an
// exploited chain to code execution.
//
// It asks WFS (through /geoserver/ows) to drop a stored query that doesn't
// exist, as service=WFS and as service=x/WFS: the plain request refused
// (401 or 403) and the prefixed one answered by WFS itself (the query
// doesn't exist) is the finding. Nothing exists to drop, so nothing
// changes.
type GeoServerService struct{}

func (GeoServerService) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.geoserver-service",
		Name: "GeoServer service security bypassed by a prefix (CVE-2026-129243)",
		Description: "Asks GeoServer's WFS to drop a stored query that doesn't exist as service=WFS and as service=x/WFS: the " +
			"first refused and the second answered by WFS means anyone runs administrators' operations. Nothing changes.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "geoserver", "auth"},
		Rules:         []string{ruleGeoServerService},
	}
}

func (GeoServerService) Run(ctx context.Context, env *engine.Env) error {
	base := "/geoserver/"
	if before, _, found := strings.Cut(env.Target.Path, "/geoserver"); found {
		base = before + "/geoserver/"
	}
	id := "yawast" + strings.ToLower(inject.Letters(10))
	drop := func(service string) *httpx.Exchange {
		u := env.Target.ResolveReference(&url.URL{Path: base + "ows",
			RawQuery: "service=" + url.QueryEscape(service) + "&version=2.0.0&request=DropStoredQuery&STOREDQUERY_ID=" + id})
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			return nil
		}
		return ex
	}
	plain := drop("WFS")
	if plain == nil || (plain.Response.StatusCode != http.StatusUnauthorized && plain.Response.StatusCode != http.StatusForbidden) {
		return nil // not refused: no rule to bypass (or not GeoServer)
	}
	ex := drop("x/WFS")
	if ex == nil || !bytes.Contains(ex.Body, []byte("Stored query "+id+" does not exist")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "service=x/WFS&request=DropStoredQuery&STOREDQUERY_ID=" + id
	ev.Highlight = "Stored query " + id + " does not exist"
	ev.Data = map[string]string{"shown": "DropStoredQuery, refused as service=WFS (an administrators' operation), was " +
		"answered by WFS as service=x/WFS: the service rules match the name as given, the dispatcher strips the prefix"}
	ev.Related = append(ev.Related, plain.Exchange("As service=WFS"))
	env.Emit(finding.Finding{RuleID: ruleGeoServerService, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet, Parameter: "service", ParameterIn: "query"},
		Evidence: ev})
	return nil
}
