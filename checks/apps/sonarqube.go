package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SonarQube{}) }

const ruleSonarSettings = "app.sonarqube.cve-2020-27986"

// sonarSecretKeys are setting keys that hold credentials (SMTP, SCM, the
// GitLab and GitHub integrations).
var sonarSecretKeys = []string{"email.smtp_password", "email.smtp_username", "sonar.svn.password", "sonar.svn.username",
	"sonar.auth.gitlab.secret", "sonar.auth.github.clientSecret", "sonar.auth.bitbucket.clientSecret", "sonar.pullrequest"}

// SonarQube checks SonarQube for CVE-2020-27986 (before 8.6, where forced
// authentication became the default): anyone reads the server's settings
// through /api/settings/values, among them the SMTP account's credentials
// and the SCM and DevOps platform integrations' secrets, in the clear.
//
// On SonarQube (/api/system/status names its version), it asks
// /api/settings/values without credentials: the settings listed is the
// finding, and the credential settings among them are named. GET requests
// only. 8.6 answers 401 unless anonymous access is turned back on.
type SonarQube struct{}

func (SonarQube) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.sonarqube",
		Name: "SonarQube settings readable without credentials (CVE-2020-27986)",
		Description: "On SonarQube, lists /api/settings/values without credentials: the settings served (with their " +
			"credentials, where set) mean anyone reads them. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "sonarqube", "java", "information-disclosure"},
		Rules:         []string{ruleSonarSettings},
	}
}

func (SonarQube) Run(ctx context.Context, env *engine.Env) error {
	base := strings.TrimSuffix(env.Target.Path, "/")
	status, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: base + "/api/system/status"}).String())
	if err != nil || status.Response.StatusCode != http.StatusOK {
		return nil
	}
	var st struct {
		Version string `json:"version"`
		Status  string `json:"status"`
	}
	if json.Unmarshal(status.Body, &st) != nil || st.Version == "" || st.Status == "" {
		return nil // not SonarQube
	}
	settingsURL := env.Target.ResolveReference(&url.URL{Path: base + "/api/settings/values"}).String()
	ex, err := env.HTTP.Get(ctx, settingsURL)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var sv struct {
		Settings []struct {
			Key string `json:"key"`
		} `json:"settings"`
	}
	if json.Unmarshal(ex.Body, &sv) != nil || len(sv.Settings) == 0 {
		return nil
	}
	var secrets []string
	for _, s := range sv.Settings {
		for _, k := range sonarSecretKeys {
			if strings.HasPrefix(s.Key, k) {
				secrets = append(secrets, s.Key)
			}
		}
	}
	sort.Strings(secrets)
	ev := ex.Evidence()
	n := strconv.Itoa(len(sv.Settings))
	ev.Data = map[string]string{"version": st.Version, "settings": n,
		"shown": "/api/settings/values listed " + n + " of SonarQube " + st.Version + "'s settings without credentials"}
	if len(secrets) > 0 {
		ev.Data["credential_settings"] = strings.Join(secrets, ", ")
		ev.Highlight = secrets[0]
	}
	env.Emit(finding.Finding{RuleID: ruleSonarSettings, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: settingsURL, Method: http.MethodGet}, Evidence: ev})
	return nil
}
