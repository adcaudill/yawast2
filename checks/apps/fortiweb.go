package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(FortiWeb{}) }

const (
	ruleFortiWebTraversal = "app.fortiweb.cve-2025-64446"
	fortiWebTraversal     = "/api/v2.0/cmdb/system/admin%3F/../../../../../cgi-bin/fwbcgi"
)

// FortiWeb checks Fortinet FortiWeb's management interface for
// CVE-2025-64446 (7.6.0 to 7.6.4, 8.0.0 and 8.0.1, 7.4 before 7.4.10, 7.2
// before 7.2.12, 7.0 before 7.0.12): the REST API's path, followed by
// ../, reaches cgi-bin/fwbcgi past the API's authentication, and fwbcgi
// then acts as whichever administrator a CGIINFO header names, so anyone
// creates administrators (exploited widely, CISA KEV).
//
// It asks fwbcgi directly (refused: "invalid URL") and the admin API
// (401), then fwbcgi through the traversal, with no CGIINFO header:
// fwbcgi's own answer (errcode 0) is the finding. Nobody is impersonated
// and nothing is written. Firm: no fixed build to compare.
//
// It runs on FortiWeb (its login page's title). Validated on 7.6.3 in
// test/labs/fortiweb (VulnCheck's image).
type FortiWeb struct{}

func (FortiWeb) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.fortiweb",
		Name: "Fortinet FortiWeb API path traversal to fwbcgi (CVE-2025-64446)",
		Description: "On FortiWeb, asks cgi-bin/fwbcgi through the REST API's path and ../, without a CGIINFO header: " +
			"fwbcgi's answer, where it's refused directly and the API wants a sign-in, is the finding. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "fortinet", "traversal", "auth"},
		Rules:         []string{ruleFortiWebTraversal},
	}
}

func (FortiWeb) Run(ctx context.Context, env *engine.Env) error {
	origin := env.Target.Scheme + "://" + env.Target.Host
	get := func(raw string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/", nil)
		if err != nil {
			return nil
		}
		req.URL.Opaque = raw // sent as written
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	login, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !bytes.Contains(login.Body, []byte("<title>FortiWeb")) {
		return nil
	}
	direct := get("/cgi-bin/fwbcgi")
	api := get("/api/v2.0/cmdb/system/admin")
	if direct == nil || api == nil || bytes.Contains(direct.Body, []byte(`"errcode": "0"`)) ||
		(api.Response.StatusCode != http.StatusUnauthorized && api.Response.StatusCode != http.StatusForbidden) {
		return nil // fwbcgi or the API open anyway: nothing to tell
	}
	ex := get(fortiWebTraversal)
	if ex == nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte(`"errcode": "0"`)) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = fortiWebTraversal
	ev.Highlight = `"errcode": "0"`
	ev.Related = append(ev.Related, direct.Exchange("fwbcgi asked directly: refused"), api.Exchange("The admin API: wants a sign-in"))
	ev.Data = map[string]string{"shown": "cgi-bin/fwbcgi, reached through the REST API's path and ../, answered (" +
		ex.Response.Status + ", errcode 0) without a session, where it refuses a direct request and the API answers " +
		api.Response.Status + "; with a CGIINFO header it acts as any administrator (not sent)"}
	env.Emit(finding.Finding{RuleID: ruleFortiWebTraversal, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: origin + "/api/v2.0/cmdb/system/admin%3F/", Method: http.MethodGet, Parameter: "path",
			ParameterIn: "path"}, Evidence: ev})
	return nil
}
