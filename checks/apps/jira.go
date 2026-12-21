package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Jira{}) }

const (
	ruleJiraWebResource = "app.jira.cve-2026-21589"
	ruleJiraSemicolon   = "app.jira.cve-2021-26086"
	ruleJiraContact     = "app.jira.cve-2019-11581"
	// jiraWebResource climbs out of a web resource's download folder: '::'
	// stands for '/', and the server turns it back after checking the path.
	jiraWebResource = "/download/resources/jira.webresources:color-picker-popup/images/..::..::..::..::..::WEB-INF::web.xml"
)

var (
	jiraApp     = regexp.MustCompile(`<meta name="application-name" content="JIRA"`)
	jiraVersion = regexp.MustCompile(`<meta name="ajs-version-number" content="(\d+\.\d+\.\d+)"`)
	// jiraWebXML is Jira's deployment descriptor: harmless to read (no
	// secrets), and only ever served through a flaw.
	jiraWebXML = []byte("<display-name>Atlassian JIRA Web Application</display-name>")
)

// Jira checks Atlassian Jira Server and Data Center for flaws exploited in
// the wild (CISA KEV):
//
//   - CVE-2026-21589 (Jira from 7.1, before 9.12.40, 10.3.26 and 11.3.12;
//     the same web resource code is in Confluence, Bitbucket and the rest):
//     a web resource download path with '::' for '/' climbs out of its
//     folder. The check asks /download/resources/…/images/..::(×5)WEB-INF::web.xml:
//     Jira's deployment descriptor served is the finding (certain).
//   - CVE-2021-26086 (before 8.5.14, 8.13.6 and 8.16.1): /s/<x>/_/;/WEB-INF/
//     reaches files under WEB-INF. The check asks /WEB-INF/web.xml (refused)
//     and /s/<random>/_/;/WEB-INF/web.xml: the descriptor served is the
//     finding (certain).
//   - CVE-2019-11581 (before 7.6.14, 7.13.5, 8.0.3, 8.1.2 and 8.2.3): the
//     Contact Administrators form renders its fields as a template, so
//     anyone runs code, when the form is on (it needs an outgoing mail
//     server). Reported firm when the version is affected and
//     /secure/ContactAdministrators!default.jspa serves the form: the
//     template is rendered into the mail, so the proof would send one.
//
// web.xml is read only to show it's served; nothing in it is reported.
// Validated on 8.1.0, 8.5.14 and 10.3.26 in test/labs/jira.
type Jira struct{}

func (Jira) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.jira",
		Name: "Atlassian Jira file reads and contact form template injection (CVE-2026-21589, CVE-2021-26086, CVE-2019-11581)",
		Description: "On Jira, asks for WEB-INF/web.xml through a web resource's '..::' path and through /s/…/_/;/: the " +
			"deployment descriptor served is the finding. Reports the contact form's template injection when the version " +
			"is affected and the form is on. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "jira", "atlassian", "java", "traversal"},
		Rules:         []string{ruleJiraWebResource, ruleJiraSemicolon, ruleJiraContact},
	}
}

func (Jira) Run(ctx context.Context, env *engine.Env) error {
	login, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/login.jsp"}).String())
	if err != nil || !jiraApp.Match(login.Body) {
		return nil
	}
	origin := env.Target.Scheme + "://" + env.Target.Host
	get := func(raw string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/", nil)
		if err != nil {
			return nil
		}
		req.URL.Opaque = raw // sent as written
		// Asked for gzip, Jira compresses these files but keeps the plain
		// Content-Length, and the read waits for bytes that never come.
		req.Header.Set("Accept-Encoding", "identity")
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	direct := get("/WEB-INF/web.xml")
	if direct == nil || bytes.Contains(direct.Body, jiraWebXML) {
		return nil // served anyway: nothing to tell
	}
	served := func(ex *httpx.Exchange) bool {
		return ex != nil && ex.Response.StatusCode == http.StatusOK && bytes.Contains(ex.Body, jiraWebXML)
	}
	report := func(rule string, ex *httpx.Exchange, raw, how string) {
		ev := ex.Evidence()
		ev.Payload = raw
		ev.Highlight = string(jiraWebXML)
		if ev.Response != nil {
			ev.Response.Body = "(WEB-INF/web.xml, Jira's deployment descriptor: not kept)"
		}
		ev.Related = append(ev.Related, direct.Exchange("/WEB-INF/web.xml asked directly: refused"))
		ev.Data = map[string]string{"shown": "WEB-INF/web.xml (Atlassian JIRA Web Application) served without a session " +
			how + "; asked directly, it's refused (" + direct.Response.Status + ")"}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: origin + raw[:strings.LastIndex(raw, "/")+1], Method: http.MethodGet,
				Parameter: "path", ParameterIn: "path"}, Evidence: ev})
	}
	if ex := get(jiraWebResource); served(ex) {
		report(ruleJiraWebResource, ex, jiraWebResource, "through a web resource's download path, '::' standing for '/'")
	}
	semi := "/s/" + strings.ToLower(inject.Token(8)) + "/_/;/WEB-INF/web.xml"
	if ex := get(semi); served(ex) {
		report(ruleJiraSemicolon, ex, semi, "through /s/…/_/;/")
	}
	jiraContact(ctx, env, login)
	return nil
}

// jiraContact reports CVE-2019-11581 from an affected version with the
// Contact Administrators form on.
func jiraContact(ctx context.Context, env *engine.Env, login *httpx.Exchange) {
	m := jiraVersion.FindSubmatch(login.Body)
	if m == nil {
		return
	}
	v, ok := versions.ParseVersion(string(m[1]))
	if intro, _ := versions.ParseVersion("4.4.0"); !ok || versions.Compare(v, intro) < 0 {
		return
	}
	fixed := teamcityAffected(v, []string{"7.6.14", "7.13.5", "8.0.3", "8.1.2", "8.2.3"})
	if fixed == "" {
		return
	}
	form, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/secure/ContactAdministrators!default.jspa"}).String())
	if err != nil || !bytes.Contains(form.Body, []byte(`id="contact-administrators"`)) {
		return // the form is off (the default): not exploitable
	}
	ev := form.Evidence()
	ev.Highlight = `id="contact-administrators"`
	ev.Related = append(ev.Related, login.Exchange("The login page: Jira "+string(m[1])))
	ev.Data = map[string]string{"version": string(m[1]), "fixed": fixed, "shown": "Jira " + string(m[1]) + " serves the " +
		"Contact Administrators form, whose fields are rendered as a template into the mail it sends (not sent: the proof " +
		"is the mail)"}
	env.Emit(finding.Finding{RuleID: ruleJiraContact, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: form.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
}
