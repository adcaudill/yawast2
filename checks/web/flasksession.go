package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/flasksession"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(FlaskSession{}) }

const (
	ruleFlaskSecret    = "http.flask.weak-secret"      //nolint:gosec // a rule ID, not a credential
	ruleSupersetSecret = "app.superset.cve-2023-27524" //nolint:gosec // a rule ID, not a credential
	ruleAirflowSecret  = "app.airflow.cve-2020-17526"  //nolint:gosec // a rule ID, not a credential
)

// airflowPage recognizes Apache Airflow's pages.
var airflowPage = regexp.MustCompile(`<title>Airflow|airflow\.apache\.org/docs|/static/pin_100\.png`)

// supersetPage recognizes Apache Superset's pages.
var supersetPage = regexp.MustCompile(`<title>Superset</title>|/static/assets/images/superset-logo|&#34;version_string&#34;`)

// FlaskSession checks the Flask session cookies the site sets for a secret
// key known to be used: shipped as a default, or printed in documentation
// and tutorials (Apache Superset's, CVE-2023-27524; Apache Airflow's,
// CVE-2020-17526; Flask's tutorials; placeholders). It verifies each cookie's signature (HMAC-SHA1, as
// itsdangerous signs Flask's sessions) against them, without sending
// anything: whoever has the key can sign a session of their own (any
// user, an administrator) for the site to accept.
//
// It reads the cookies the scan collected; on Apache Superset (its pages,
// or its root's redirect to /superset/welcome/), whose login page sets a
// session for every visitor, it asks for /login/ when none was collected,
// and on Apache Airflow (its pages), for /admin/ and /login/. Superset's
// keys are reported as CVE-2023-27524 on any version (2.1.0 refuses only
// its own default at start, and deployments copy the documented
// examples), Airflow's as CVE-2020-17526. Validated on Superset 2.0.1,
// 2.1.0, and 4.1.1 and a Flask app in test/labs/superset, and on Airflow
// 1.10.10, 1.10.11, and 1.10.15 in test/labs/airflow.
type FlaskSession struct{}

func (FlaskSession) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.flask-session",
		Name: "Flask session signed with a known key (CVE-2023-27524, CVE-2020-17526)",
		Description: "Checks the Flask session cookies the site sets against secret keys known to be used (Apache " +
			"Superset's defaults and documented examples, Apache Airflow's default, Flask's tutorials, placeholders), " +
			"by their signature: nothing is sent. On Superset and Airflow, asks for a page that sets a session when " +
			"none was collected.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"http", "session", "flask", "superset"},
		Rules:         []string{ruleFlaskSecret, ruleSupersetSecret, ruleAirflowSecret},
	}
}

func (FlaskSession) Run(ctx context.Context, env *engine.Env) error {
	superset, airflow := false, false
	seen := map[string]bool{}
	tried := false
	check := func(ex *httpx.Exchange) bool {
		for _, c := range ex.Response.Cookies() {
			if seen[c.Name] {
				continue
			}
			s, ok := flasksession.Parse(c.Value)
			if !ok {
				continue
			}
			tried = true
			seen[c.Name] = true
			k, ok := s.Known()
			if !ok {
				continue
			}
			rule := ruleFlaskSecret
			switch {
			case k.Product == "superset" || superset:
				rule = ruleSupersetSecret
			case k.Product == "airflow" || airflow:
				rule = ruleAirflowSecret
			}
			ev := ex.Evidence()
			ev.Highlight = c.Name + "="
			ev.Data = map[string]string{"cookie": c.Name, "key": printable(k.Secret), "key_source": k.Source,
				"session": string(s.Data())}
			env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method, Parameter: c.Name, ParameterIn: "cookie"},
				Evidence: ev})
			return true
		}
		return false
	}
	var supersetBase, airflowBase *url.URL
	for _, ex := range facts.SortedPages(env.KB) {
		// An Airflow page, or a root redirecting to /admin/ (Airflow 1.10's
		// UI; Airflow if the page says so).
		if airflowBase == nil && (airflowPage.Match(ex.Body) || strings.HasSuffix(ex.Response.Header.Get("Location"), "/admin/")) {
			airflow = airflowPage.Match(ex.Body)
			u := *ex.Request.URL
			u.Path, u.RawQuery = "/", ""
			airflowBase = &u
		}
		// A Superset page, or its root's redirect to /superset/welcome/.
		if supersetBase == nil && (supersetPage.Match(ex.Body) || strings.HasSuffix(ex.Response.Header.Get("Location"), "/superset/welcome/")) {
			superset = true
			u := *ex.Request.URL
			u.Path, u.RawQuery = "/", ""
			supersetBase = &u
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if check(ex) {
			return nil
		}
	}
	if supersetBase != nil && !tried {
		if ex, err := env.HTTP.Get(ctx, supersetBase.ResolveReference(&url.URL{Path: "login/"}).String()); err == nil && ex.Response.StatusCode == http.StatusOK {
			check(ex)
		}
	}
	// Airflow sets a session for every visitor: on /admin/ (1.10's UI) and
	// /login/ (the RBAC UI, and 2.x). A root redirecting to /admin/ is
	// Airflow only if /admin/ says so.
	if airflowBase != nil && !tried {
		for _, p := range []string{"admin/", "login/"} {
			ex, err := env.HTTP.Get(ctx, airflowBase.ResolveReference(&url.URL{Path: p}).String())
			if err != nil || ex.Response.StatusCode != http.StatusOK {
				continue
			}
			airflow = airflow || airflowPage.Match(ex.Body)
			if check(ex) || !airflow {
				break // reported, or not Airflow (its cookie checked all the same)
			}
		}
	}
	return nil
}

// printable shows a key with its control characters escaped.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteString(`\x` + string("0123456789abcdef"[r>>4]) + string("0123456789abcdef"[r&15]))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
