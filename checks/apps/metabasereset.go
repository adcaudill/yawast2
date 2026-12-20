package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MetabaseReset{}) }

const ruleMetabaseReset = "app.metabase.cve-2026-72898"

var metabaseTag = regexp.MustCompile(`^v[01]\.(\d+)\.`)

// MetabaseReset checks Metabase for CVE-2026-72898 (0.58 to 0.63, before
// 0.58.24, 0.59.21, 0.60.17, 0.61.11, 0.62.8 and 0.63.5, and the matching
// Enterprise 1.x releases): /api/session/reset_password takes keys beyond
// its token and password, and a user-id key reaches the user lookup's SQL,
// where a {"raw": "..."} object is HoneySQL's raw clause, so anyone runs
// SQL on the application database and makes themselves an administrator.
// Exploited in the wild, before its disclosure.
//
// On Metabase (its public /api/session/properties, which gives its
// version), from 0.58 (1.58) on, it posts reset_password a reset with an
// invalid token and a user-id of 1 (a number: no SQL): the reset refused
// for its token, the extra key taken, is the finding (firm). Fixed
// releases refuse the key itself ("disallowed key"). The SQL can't be shown
// without harm: the provider chain swallows its errors, and the default
// application database (H2) has no sleep.
type MetabaseReset struct{}

func (MetabaseReset) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.metabase-reset",
		Name: "Metabase password reset SQL injection (CVE-2026-72898)",
		Description: "On Metabase 0.58 or later, posts a password reset with an invalid token and an extra user-id key (a " +
			"number): the key taken (fixed releases refuse it) means anyone reaches the user lookup's SQL. No SQL is sent.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "metabase", "sqli"},
		Rules:         []string{ruleMetabaseReset},
	}
}

func (MetabaseReset) Run(ctx context.Context, env *engine.Env) error {
	props, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/session/properties"}).String())
	if err != nil || props.Response.StatusCode != http.StatusOK {
		return nil
	}
	var p struct {
		Version struct {
			Tag string `json:"tag"`
		} `json:"version"`
	}
	if json.Unmarshal(props.Body, &p) != nil {
		return nil
	}
	m := metabaseTag.FindStringSubmatch(p.Version.Tag)
	if m == nil {
		return nil
	}
	if minor, _ := strconv.Atoi(m[1]); minor < 58 {
		return nil
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/session/reset_password"}).String()
	const body = `{"token":"1_yawast","password":"Yawast-check-not-set-9!","user-id":1}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusBadRequest || bytes.Contains(ex.Body, []byte("disallowed key")) ||
		!bytes.Contains(ex.Body, []byte("Invalid reset token")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = body
	ev.Highlight = "Invalid reset token"
	ev.Data = map[string]string{"version": p.Version.Tag, "shown": "the password reset took a user-id key beside its token " +
		"(refusing only the token), where fixed releases refuse the key: given as {\"raw\": \"...\"}, it runs as SQL in the " +
		"user lookup"}
	env.Emit(finding.Finding{RuleID: ruleMetabaseReset, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "user-id", ParameterIn: "body"}, Evidence: ev})
	return nil
}
