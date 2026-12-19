package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GrafanaRedirect{}) }

const ruleGrafanaRedirect = "app.grafana.cve-2025-4123"

// GrafanaRedirect checks Grafana for CVE-2025-4123 (before 10.4.18, 11.2.9,
// 11.3.6, 11.4.4, 11.5.4, 11.6.1 with their security releases, and 12.0.0
// +security-01): the static file handler cleans a path's encoded climb and
// redirects to the result, so /public/..%2F%5c<host>%2F%3F%2F..%2F..
// sends the browser to /\<host>/?/../.., which it reads as //<host>/: an
// open redirect, and with a plugin served from that host, script on
// Grafana's origin.
//
// It isn't left to inject.redirect: the shape is the handler's own (a
// climb out of /public/ ending in an encoded ?, kept in the redirect). On Grafana (its boot data, on the collected pages or /login), it asks for that path with a random host
// under example.com: a Location of /\<host> or //<host> is the finding. One
// GET. Validated on 11.6.0 and 11.6.2 in test/labs/grafana-redirect.
type GrafanaRedirect struct{}

func (GrafanaRedirect) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.grafana-redirect",
		Name: "Grafana static path open redirect (CVE-2025-4123)",
		Description: "On Grafana, asks /public/..%2F%5c<host>%2F%3F%2F..%2F..: a redirect to /\\<host> (another site, to " +
			"a browser) means the static handler redirects anywhere.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "grafana", "go", "redirect"},
		Rules:         []string{ruleGrafanaRedirect},
	}
}

func (GrafanaRedirect) Run(ctx context.Context, env *engine.Env) error {
	grafana := false
	for _, ex := range pages(env) {
		if grafanaPage.Match(ex.Body) {
			grafana = true
			break
		}
	}
	if !grafana {
		// Grafana's root redirects to /login, which the collected pages
		// may not hold.
		ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/login"}).String())
		if err != nil || !grafanaPage.Match(ex.Body) {
			return nil
		}
	}
	host := "yw" + strings.ToLower(inject.Letters(8)) + ".example.com"
	path := "/public/..%2F%5c" + host + "%2F%3F%2F..%2F.."
	req, err := rawRequest(ctx, env, http.MethodGet, path, "")
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode/100 != 3 {
		return nil
	}
	loc := ex.Response.Header.Get("Location")
	// A run of slashes and backslashes, then the host: a browser reads
	// /\host and //host alike, as another host.
	rest := strings.TrimLeft(loc, `/\`)
	if len(loc)-len(rest) < 2 || !strings.HasPrefix(rest, host) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = path
	ev.Highlight = loc
	ev.Data = map[string]string{"location": loc,
		"shown": `the static handler redirected to /\` + host + `, which a browser follows to that host`}
	u := env.Target.ResolveReference(&url.URL{Path: "/"}).String() + strings.TrimPrefix(path, "/")
	env.Emit(finding.Finding{RuleID: ruleGrafanaRedirect, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
	return nil
}
