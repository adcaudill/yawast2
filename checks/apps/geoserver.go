package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GeoServer{}) }

const ruleGeoServerEval = "app.geoserver.cve-2024-36401"

var (
	// geoFeatureType is a feature type's name in WFS capabilities.
	geoFeatureType = regexp.MustCompile(`<FeatureType[^>]*>\s*<Name>([^<]+)</Name>`)
	// geoEvaluated is the cast GeoServer fails at when a property name was
	// evaluated: the result's class, named.
	geoEvaluated = regexp.MustCompile(`class (java\.util\.Locale) cannot be cast to class org\.opengis\.feature\.type\.AttributeDescriptor`)
)

// GeoServer checks GeoServer (GeoTools) for CVE-2024-36401 (before 2.23.6,
// 2.24.4, and 2.25.2): OGC requests' property names are evaluated as
// XPath by commons-jxpath, which calls Java methods, so anyone can run code
// without credentials (exploited widely since July 2024).
//
// On GeoServer (its WFS answering GetCapabilities), it asks WFS
// GetPropertyValue, for the first feature type the capabilities list, for
// the property java.util.Locale.getDefault(): a vulnerable server calls it
// and fails casting the Locale it got, naming its class; a fixed one
// answers "No such attribute". Reading the default locale changes
// nothing. Validated on 2.23.2 and 2.25.2 in test/labs/geoserver.
type GeoServer struct{}

func (GeoServer) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.geoserver",
		Name: "GeoServer property name evaluation (CVE-2024-36401)",
		Description: "On GeoServer, asks WFS GetPropertyValue for the property java.util.Locale.getDefault(): a server " +
			"that calls it (and names the Locale it can't cast) runs Java from requests. Changes nothing.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "java")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "geoserver", "java", "rce"},
		Rules:         []string{ruleGeoServerEval},
	}
}

// geoServerWFS is the WFS endpoint of the GeoServer at the target (at
// /geoserver/, or the target's own path under it), and a feature type it
// serves, from its capabilities.
func geoServerWFS(ctx context.Context, env *engine.Env) (*url.URL, string) {
	bases := []string{"/geoserver/"}
	if p := env.Target.Path; strings.Contains(p, "/geoserver") {
		bases = []string{p[:strings.Index(p, "/geoserver")] + "/geoserver/"}
	}
	for _, b := range bases {
		wfs := env.Target.ResolveReference(&url.URL{Path: b + "wfs"})
		caps := *wfs
		caps.RawQuery = "service=WFS&version=2.0.0&request=GetCapabilities"
		ex, err := env.HTTP.Get(ctx, caps.String())
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		if m := geoFeatureType.FindSubmatch(ex.Body); m != nil {
			return wfs, string(m[1])
		}
	}
	return nil, ""
}

func (GeoServer) Run(ctx context.Context, env *engine.Env) error {
	wfs, typeName := geoServerWFS(ctx, env)
	if wfs == nil {
		return nil
	}
	probe := *wfs
	probe.RawQuery = url.Values{"service": {"WFS"}, "version": {"2.0.0"}, "request": {"GetPropertyValue"},
		"typeNames": {typeName}, "valueReference": {"java.util.Locale.getDefault()"}}.Encode()
	ex, err := env.HTTP.Get(ctx, probe.String())
	if err != nil {
		return nil
	}
	m := geoEvaluated.Find(ex.Body)
	if m == nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "valueReference=java.util.Locale.getDefault()"
	ev.Highlight = string(m)
	ev.Data = map[string]string{"type_name": typeName,
		"shown": "the property name was evaluated: GeoServer called java.util.Locale.getDefault() and failed to cast the Locale it returned"}
	env.Emit(finding.Finding{RuleID: ruleGeoServerEval, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: probe.String(), Method: http.MethodGet, Parameter: "valueReference", ParameterIn: "query"},
		Evidence: ev})
	return nil
}
