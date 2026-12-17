package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Nacos{}) }

const (
	ruleNacosUABypass = "app.nacos.cve-2021-29441" //nolint:gosec // a rule ID, not a credential
	ruleNacosNoAuth   = "app.nacos.unauthenticated"
)

// nacosPage recognizes Nacos's console.
var nacosPage = regexp.MustCompile(`<title>Nacos</title>|/nacos/console-fe/|console-ui/public`)

// Nacos checks Alibaba Nacos (service discovery and configuration) for
// access without credentials, reading the role list (role names and the
// users holding them, no passwords):
//
//   - authentication off (nacos.core.auth.enabled=false, the default
//     before 2.2.2): the list is served to anyone, and so is everything
//     else, the configurations (with the database and service credentials
//     they hold) included, read and write;
//   - CVE-2021-29441 (before 1.4.1): authentication on, but a request
//     whose User-Agent is Nacos-Server (meant for its own cluster) skips
//     it; shown by the list refused without that User-Agent and served
//     with it.
//
// It runs where the target is Nacos (its console under /nacos/, or the
// target itself). GET requests only. Validated on 1.4.0 with
// authentication on and off and 1.4.1 in test/labs/nacos.
type Nacos struct{}

func (Nacos) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.nacos",
		Name: "Nacos without authentication, and its User-Agent bypass (CVE-2021-29441)",
		Description: "On Nacos, reads the role list without credentials, and with the User-Agent Nacos-Server: served " +
			"either way, authentication is off; refused without it and served with it, it's bypassed. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "nacos", "auth"},
		Rules:         []string{ruleNacosUABypass, ruleNacosNoAuth},
	}
}

// nacosBase is the Nacos base URL (what comes before v1/), from the
// collected pages, or the conventional /nacos/ where a page shows the
// console.
func nacosBase(env *engine.Env) *url.URL {
	for _, ex := range pages(env) {
		if !nacosPage.Match(ex.Body) && !strings.Contains(ex.Request.URL.Path, "/nacos") {
			continue
		}
		u := *ex.Request.URL
		u.RawQuery, u.Fragment = "", ""
		if i := strings.Index(u.Path, "/nacos"); i >= 0 {
			u.Path = u.Path[:i] + "/nacos/"
		} else {
			u.Path = "/nacos/"
		}
		return &u
	}
	return nil
}

func (Nacos) Run(ctx context.Context, env *engine.Env) error {
	base := nacosBase(env)
	if base == nil {
		return nil
	}
	roles := base.ResolveReference(&url.URL{Path: "v1/auth/roles", RawQuery: "pageNo=1&pageSize=1"}).String()
	get := func(ua string) (*httpx.Exchange, bool) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, roles, nil)
		if err != nil {
			return nil, false
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil, false
		}
		var page struct {
			TotalCount *int              `json:"totalCount"`
			PageItems  []json.RawMessage `json:"pageItems"`
		}
		return ex, ex.Response.StatusCode == http.StatusOK && json.Unmarshal(ex.Body, &page) == nil && page.TotalCount != nil
	}
	plain, open := get("")
	if plain == nil {
		return nil
	}
	loc := finding.Location{URL: roles, Method: http.MethodGet}
	if open {
		emitNacos(env, ruleNacosNoAuth, plain, loc, "", "the role list was served without credentials: authentication is off")
		return nil
	}
	if plain.Response.StatusCode != http.StatusForbidden && plain.Response.StatusCode != http.StatusUnauthorized {
		return nil
	}
	if bypass, ok := get("Nacos-Server"); ok {
		loc.Parameter, loc.ParameterIn = "User-Agent", "header"
		emitNacos(env, ruleNacosUABypass, bypass, loc, "User-Agent: Nacos-Server",
			"refused without credentials ("+http.StatusText(plain.Response.StatusCode)+"), served with User-Agent: Nacos-Server")
	}
	return nil
}

func emitNacos(env *engine.Env, rule string, ex *httpx.Exchange, loc finding.Location, payload, how string) {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = `"pageItems"`
	ev.Data = map[string]string{"shown": how}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev})
}
