package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(IvantiVTM{}) }

const ruleIvantiVTMWizard = "app.ivanti-vtm.cve-2024-7593"

// IvantiVTM checks Ivanti (formerly Pulse Secure) Virtual Traffic Manager
// for CVE-2024-7593 (before 22.2R1, 22.3R3, 22.5R2, 22.6R2 and 22.7R2):
// the admin wizard skips authentication when the request has error=1, so
// anyone creates an administrator through its local users section
// (exploited, CISA KEV).
//
// It asks wizard.fcgi?section=Access Management:LocalUsers (sent to sign
// in), then the same with error=1: the local users page, with its
// create-user form, served without a session is the finding. GET requests
// only; it never submits the form.
//
// It runs on vTM (its login page). Validated on 22.7R1 in
// test/labs/ivanti-vtm (VulnCheck's image; no fixed one).
type IvantiVTM struct{}

func (IvantiVTM) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.ivanti-vtm",
		Name: "Ivanti Virtual Traffic Manager admin wizard authentication bypass (CVE-2024-7593)",
		Description: "On vTM, asks the admin wizard's local users section with error=1 after it's sent to sign in " +
			"without: the create-user form served without a session is the finding. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "ivanti", "auth"},
		Rules:         []string{ruleIvantiVTMWizard},
	}
}

func (IvantiVTM) Run(ctx context.Context, env *engine.Env) error {
	login, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/apps/zxtm/login.cgi"}).String())
	if err != nil || login.Response.StatusCode != http.StatusOK || !bytes.Contains(login.Body, []byte("Virtual Traffic Manager")) {
		return nil
	}
	section := "section=Access+Management%3ALocalUsers"
	wizard := env.Target.ResolveReference(&url.URL{Path: "/apps/zxtm/wizard.fcgi"})
	plainURL := *wizard
	plainURL.RawQuery = section
	plain, err := env.HTTP.Get(ctx, plainURL.String())
	if err != nil || plain.Response.StatusCode == http.StatusOK && bytes.Contains(plain.Body, []byte("form_create_user")) {
		return nil // no sign-in asked for anyway: not this
	}
	probeURL := *wizard
	probeURL.RawQuery = "error=1&" + section
	ex, err := env.HTTP.Get(ctx, probeURL.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("wizardtitletext")) ||
		!bytes.Contains(ex.Body, []byte("form_create_user")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = "form_create_user"
	ev.Related = append(ev.Related, plain.Exchange("Without error=1: sent to sign in"))
	ev.Data = map[string]string{"shown": "the admin wizard's local users page, with its form for creating users (an " +
		"administrator, given group=admin), served without a session when the request had error=1; without it the wizard " +
		"sent yawast to sign in (" + plain.Response.Status + "). The form wasn't submitted."}
	env.Emit(finding.Finding{RuleID: ruleIvantiVTMWizard, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: probeURL.String(), Method: http.MethodGet, Parameter: "error", ParameterIn: "query"},
		Evidence: ev})
	return nil
}
