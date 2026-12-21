package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SmarterMail{}) }

const (
	ruleSmarterMailUpload = "app.smartermail.cve-2025-52691"
	ruleSmarterMailReset  = "app.smartermail.cve-2026-23760"
	ruleSmarterMailHub    = "app.smartermail.cve-2026-24423"
)

// smarterMailFixes: each CVE and the build that fixed it.
var smarterMailFixes = []struct {
	rule, shown string
	fixed       int
}{
	{ruleSmarterMailUpload, "anyone uploads a file anywhere on the server, and runs it (not tried: the proof is a write)", 9413},
	{ruleSmarterMailReset, "the system administrator's password reset takes no proof of the old one, so anyone sets it " +
		"(not tried: that changes the password)", 9511},
	{ruleSmarterMailHub, "ConnectToHub takes a hub address without authentication and runs the commands that hub sends " +
		"(not tried)", 9511},
}

// SmarterMail checks SmarterTools SmarterMail for three flaws exploited in
// the wild (CISA KEV, ransomware included), from the build that
// /api/v1/licensing/about answers without authentication (firm: each proof
// writes a file, changes the administrator's password, or runs commands):
// CVE-2025-52691 (fixed in build 9413), CVE-2026-23760 and CVE-2026-24423
// (9511).
//
// Validated on build 9406 in test/labs/smartermail (VulnCheck's image).
type SmarterMail struct{}

func (SmarterMail) Meta() engine.Meta {
	return engine.Meta{
		ID:            "apps.smartermail",
		Name:          "SmarterTools SmarterMail upload, password reset and hub flaws (CVE-2025-52691, CVE-2026-23760, CVE-2026-24423)",
		Description:   "On SmarterMail, reports three exploited flaws from the build /api/v1/licensing/about answers.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "smartermail", "dotnet"},
		Rules:         []string{ruleSmarterMailUpload, ruleSmarterMailReset, ruleSmarterMailHub},
	}
}

func (SmarterMail) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/v1/licensing/about"}).String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var about struct {
		Version string `json:"version"`
		Edition *int   `json:"edition"`
	}
	if json.Unmarshal(ex.Body, &about) != nil || about.Edition == nil {
		return nil // not SmarterMail's answer
	}
	parts := strings.Split(about.Version, ".")
	build, err := strconv.Atoi(parts[len(parts)-1])
	if len(parts) != 3 || err != nil {
		return nil
	}
	for _, c := range smarterMailFixes {
		if build >= c.fixed {
			continue
		}
		ev := ex.Evidence()
		ev.Highlight = `"version":"` + about.Version + `"`
		ev.Data = map[string]string{"version": about.Version, "fixed": "build " + strconv.Itoa(c.fixed),
			"shown": "SmarterMail build " + strconv.Itoa(build) + ": " + c.shown}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
	return nil
}
