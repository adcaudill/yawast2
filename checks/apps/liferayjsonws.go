package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(LiferayJSONWS{}) }

const ruleLiferayJSONWS = "app.liferay.cve-2020-7961"

// LiferayJSONWS checks Liferay Portal for CVE-2020-7961 (before 7.2.1 CE
// GA2): its JSON web services take a parameter's class from its name
// (+defaultData:<class>) and build it from the value with Jodd JSON, before
// any permission check, so anyone instantiates a class of their choosing
// and calls its setters: c3p0's WrapperConnectionPoolDataSource
// deserializes userOverridesAsString, and code runs. Exploited widely.
//
// On Liferay (its Liferay-Portal header), it posts /api/jsonws/invoke,
// without a session (with one, the permission check comes first), a
// WrapperConnectionPoolDataSource whose userOverridesAsString is a random
// marker that isn't hex: c3p0's own error, "Failed to parse stringified
// userOverrides" holding the marker, shows the class built and its setter
// called. Nothing is deserialized; 7.2.1 GA2 answers that the class "is
// not allowed to be instantiated".
type LiferayJSONWS struct{}

func (LiferayJSONWS) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.liferay-jsonws",
		Name: "Liferay JSON web services instantiate any class (CVE-2020-7961)",
		Description: "On Liferay, has /api/jsonws/invoke build c3p0's WrapperConnectionPoolDataSource with a marker that isn't hex: " +
			"c3p0's parse error naming the marker means anyone instantiates classes and calls their setters. Nothing is deserialized.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "liferay", "java", "deserialization", "rce"},
		Rules:         []string{ruleLiferayJSONWS},
	}
}

func (LiferayJSONWS) Run(ctx context.Context, env *engine.Env) error {
	root, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !strings.Contains(root.Response.Header.Get("Liferay-Portal"), "Liferay") {
		return nil
	}
	marker := "yawast" + strings.ToLower(inject.Token(12))
	value := `{"userOverridesAsString":"HexAsciiSerializedMap:` + marker + `;"}`
	// Built by hand: the parameter's name keeps its colon, as Liferay's
	// own clients send it.
	body := "cmd=" + url.QueryEscape(`{"/expandocolumn/add-column":{}}`) + "&p_auth=" + strings.ToLower(inject.Token(8)) +
		"&tableId=1&name=2&type=3&%2BdefaultData:com.mchange.v2.c3p0.WrapperConnectionPoolDataSource=" + url.QueryEscape(value)
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/jsonws/invoke"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ex, err := env.HTTP.Do(req)
	if err != nil || !bytes.Contains(ex.Body, []byte("Failed to parse stringified userOverrides")) ||
		!bytes.Contains(ex.Body, []byte(marker)) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "+defaultData:com.mchange.v2.c3p0.WrapperConnectionPoolDataSource=" + value
	ev.Highlight = "Failed to parse stringified userOverrides. HexAsciiSerializedMap:" + marker
	ev.Data = map[string]string{"version": root.Response.Header.Get("Liferay-Portal"), "shown": "JSONWS built the class the " +
		"parameter's name gave and called its setter with yawast's value, before any permission check: c3p0's parse error " +
		"named the marker (a hex value there is deserialized)"}
	env.Emit(finding.Finding{RuleID: ruleLiferayJSONWS, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "+defaultData", ParameterIn: "body"}, Evidence: ev})
	return nil
}
