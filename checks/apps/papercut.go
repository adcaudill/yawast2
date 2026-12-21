package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PaperCut{}) }

const (
	rulePaperCutSetup   = "app.papercut.cve-2023-27350"
	rulePaperCutFilter  = "app.papercut.cve-2023-27351"
	rulePaperCutAuth    = "app.papercut.cve-2026-81578"
	rulePaperCutReflect = "app.papercut.cve-2026-82078"
	// paperCutPre24Build is 23.0.9's build: builds rise over time across
	// every line, so one at or below it predates 24.0, and so the 2026 fixes
	// (24.1.10, 25.0.13, 26.0.5).
	paperCutPre24Build = 69402
)

// paperCutBuild is the build number PaperCut stamps on its stylesheets
// (style.css?65190papercut-mf).
var paperCutBuild = regexp.MustCompile(`\.css\?(\d{5,6})papercut-(?:mf|ng)`)

// PaperCut checks PaperCut NG and MF, print management servers exploited
// widely (CISA KEV, ransomware included).
//
// CVE-2023-27350 (before 20.1.7, 21.2.11 and 22.0.9): the configuration
// wizard's last page, /app?service=page/SetupCompleted, is still served
// once the server is set up, and its Login button signs whoever presses
// it in as the administrator, who can run scripts. The check confirms /app
// is the login page (set up), then asks for that page without a session:
// "Setup Complete" with its Login button is the finding (certain; it
// doesn't press the button). CVE-2023-27351, fixed in the same releases,
// is reported with it (firm).
//
// CVE-2026-81578 and CVE-2026-82078 (before 24.1.10, 25.0.13 and 26.0.5,
// or the third emergency patch) come from the build number the login
// page's stylesheets carry: at or below 23.0.9's (firm; newer builds
// aren't told apart).
//
// It runs on PaperCut (its login page). Validated on 22.0.8 and 22.1.1 in
// test/labs/papercut.
type PaperCut struct{}

func (PaperCut) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.papercut",
		Name: "PaperCut NG/MF authentication bypasses (CVE-2023-27350, CVE-2023-27351, CVE-2026-81578, CVE-2026-82078)",
		Description: "On a set-up PaperCut, asks for the configuration wizard's last page without a session: served, with " +
			"its Login button, is CVE-2023-27350 (and CVE-2023-27351, fixed with it). Reports the 2026 pair from a build " +
			"number older than 24.0. GET requests only; it never presses Login.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "papercut", "java", "auth"},
		Rules:         []string{rulePaperCutSetup, rulePaperCutFilter, rulePaperCutAuth, rulePaperCutReflect},
	}
}

func (PaperCut) Run(ctx context.Context, env *engine.Env) error {
	login, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/app"}).String())
	if err != nil || login.Response.StatusCode != http.StatusOK || !bytes.Contains(login.Body, []byte("PaperCut")) ||
		bytes.Contains(login.Body, []byte("Configuration Wizard")) {
		return nil // not PaperCut, or not set up yet
	}
	paperCutVersion(env, login)

	probe := env.Target.ResolveReference(&url.URL{Path: "/app", RawQuery: "service=page/SetupCompleted"}).String()
	ex, err := env.HTTP.Get(ctx, probe)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("Setup Complete")) ||
		!bytes.Contains(ex.Body, []byte(`value="Login"`)) {
		return nil
	}
	loc := finding.Location{URL: probe, Method: http.MethodGet}
	ev := ex.Evidence()
	ev.Highlight = `value="Login"`
	ev.Related = append(ev.Related, login.Exchange("/app: the login page (the server is set up)"))
	ev.Data = map[string]string{"shown": "the configuration wizard's last page, Setup Complete, served without a session " +
		"on a server that's set up; its Login button signs whoever presses it in as the administrator (not pressed)"}
	env.Emit(finding.Finding{RuleID: rulePaperCutSetup, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev})
	fev := ex.Evidence()
	fev.Highlight = ev.Highlight
	fev.Data = map[string]string{"shown": "this release predates 20.1.7, 21.2.11 and 22.0.9 (its wizard bypass, " +
		"CVE-2023-27350, is open), which also fixed CVE-2023-27351's authentication bypass in SecurityRequestFilter"}
	env.Emit(finding.Finding{RuleID: rulePaperCutFilter, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: fev})
	return nil
}

// paperCutVersion reports the 2026 pair from a build older than 24.0.
func paperCutVersion(env *engine.Env, login *httpx.Exchange) {
	m := paperCutBuild.FindSubmatch(login.Body)
	if m == nil {
		return
	}
	build, err := strconv.Atoi(string(m[1]))
	if err != nil || build > paperCutPre24Build {
		return
	}
	for _, c := range []struct{ rule, shown string }{
		{rulePaperCutAuth, "a function that needs no authentication lets anyone reach what should need it (not tried: " +
			"the exploit chain's first step)"},
		{rulePaperCutReflect, "a request chooses the class the server builds, which runs code (not tried)"},
	} {
		ev := login.Evidence()
		ev.Highlight = string(m[0])
		ev.Data = map[string]string{"build": string(m[1]), "fixed": "24.1.10, 25.0.13, 26.0.5 (or the third emergency patch)",
			"shown": "PaperCut build " + string(m[1]) + ", older than 24.0: " + c.shown}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: login.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
}
