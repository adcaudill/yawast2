package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(TeamCity{}) }

const (
	ruleTeamCityBypass    = "app.teamcity.cve-2024-27198" //nolint:gosec // a rule ID, not a credential
	ruleTeamCityTraversal = "app.teamcity.cve-2024-27199"
	ruleTeamCityRPC2      = "app.teamcity.cve-2023-42793"
	ruleTeamCityXStream   = "app.teamcity.cve-2026-63077"
	ruleTeamCityAgent     = "app.teamcity.cve-2026-136858"
)

// teamcityLoginVersion is the version a TeamCity page's footer shows, even
// before sign-in and while the server starts up.
var teamcityLoginVersion = regexp.MustCompile(`(\d{4}\.\d+(?:\.\d+)?) \(build \d+\)`)

// teamcityFixes lists, for each version-gated CVE, the release that fixed
// it on each line; a line not listed, and before the first, is affected,
// and a line after the last isn't.
var teamcityFixes = []struct {
	rule, shown string
	fixed       []string // ascending, one per release line
}{
	{ruleTeamCityXStream, "the agent polling protocol deserializes XStream without resetting its type permissions: " +
		"anyone runs code (not tried: the proof is the attack)", []string{"2025.11.7", "2026.1.3"}},
	{ruleTeamCityAgent, "agent registration doesn't check an agent's authorization token: anyone poses as an authorized " +
		"build agent and receives builds and their secrets (not tried: posing as an agent takes its builds)",
		[]string{"2026.1.7", "2026.2.3", "2026.3"}},
}

var teamcityServer = regexp.MustCompile(`<server version="([^"]+)"`)

// TeamCity checks JetBrains TeamCity On-Premises for CVE-2024-27198
// (before 2023.11.4): a page that doesn't exist, asked with
// ?jsp=<path>;.jsp, forwards to that path without authentication, so the
// REST API is open to anyone (creating administrators and access tokens,
// then running builds: code). Exploited widely (CISA KEV).
//
// On TeamCity (its TeamCity-Node-Id header or login page), it asks for
// /app/rest/server (refused without credentials), then for it through a
// missing page's jsp parameter: the server's description (its version)
// served that way is the finding.
//
// And for CVE-2024-27199 (before 2023.11.4 too): a few pages behind the
// login (the diagnostics page, the HTTPS settings) are served without it
// through ../ from a public path. It asks /admin/diagnostic.jsp (refused
// without credentials), then /res/../admin/diagnostic.jsp, sent as
// written: the diagnostics page served is the finding.
//
// And for CVE-2023-42793 (before 2023.05.4): a request whose path ends
// in /RPC2 skips authentication, so anyone creates an administrator's
// access token (POST /app/rest/users/id:1/tokens/RPC2), then runs code.
// It asks /app/rest/users/id:1/tokens (refused), then the same with
// /RPC2 by GET, which creates nothing: the REST API's own answer (405,
// with DELETE and POST allowed) instead of the refusal means the request
// got past authentication.
//
// And, from the version the login page shows (firm: JetBrains' security
// patch plugin fixes a server without changing it), CVE-2026-63077 (XStream
// in agent polling, before 2025.11.7 and 2026.1.3) and CVE-2026-136858
// (agent registration, before 2026.1.7, 2026.2.3 and 2026.3); their proofs
// are the attacks.
//
// GET requests only; they read the version and the diagnostics page.
// Validated on 2023.11.3 and 2023.11.4 in test/labs/teamcity.
type TeamCity struct{}

func (TeamCity) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.teamcity",
		Name: "JetBrains TeamCity authentication bypasses (CVE-2024-27198, CVE-2024-27199, CVE-2023-42793) and affected releases",
		Description: "On TeamCity, asks a missing page for ?jsp=/app/rest/server;.jsp after /app/rest/server is refused: " +
			"the server's description served that way means the REST API is open without credentials. And asks " +
			"/res/../admin/diagnostic.jsp: the diagnostics page served means pages behind the login are open. And asks " +
			"/app/rest/users/id:1/tokens/RPC2: the REST API's answer instead of a refusal means /RPC2 skips authentication. " +
			"And reports CVE-2026-63077 and CVE-2026-136858 from the version the login page shows. " +
			"GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "teamcity", "java", "auth"},
		Rules:         []string{ruleTeamCityBypass, ruleTeamCityTraversal, ruleTeamCityRPC2, ruleTeamCityXStream, ruleTeamCityAgent},
	}
}

func (TeamCity) Run(ctx context.Context, env *engine.Env) error {
	teamcity := false
	for _, ex := range pages(env) {
		if ex.Response.Header.Get("TeamCity-Node-Id") != "" || bytes.Contains(ex.Body, []byte("TeamCity")) {
			teamcity = true
			break
		}
	}
	if !teamcity {
		return nil
	}
	teamcityJSP(ctx, env)
	teamcityRes(ctx, env)
	teamcityRPC2(ctx, env)
	teamcityVersion(ctx, env)
	return nil
}

// teamcityVersion reports the CVEs the login page's version is affected by.
func teamcityVersion(ctx context.Context, env *engine.Env) {
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/login.html"}).String())
	if err != nil || !bytes.Contains(ex.Body, []byte("TeamCity")) {
		return
	}
	m := teamcityLoginVersion.FindSubmatch(ex.Body)
	if m == nil {
		return
	}
	v, ok := versions.ParseVersion(string(m[1]))
	if !ok {
		return
	}
	for _, c := range teamcityFixes {
		fixed := teamcityAffected(v, c.fixed)
		if fixed == "" {
			continue
		}
		ev := ex.Evidence()
		ev.Highlight = string(m[0])
		ev.Data = map[string]string{"version": string(m[1]), "fixed": fixed, "shown": "TeamCity " + string(m[1]) + ": " + c.shown,
			"note": "from the version alone: JetBrains' security patch plugin fixes a server without changing it"}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
}

// teamcityAffected returns the release that fixes v, or "" if v isn't
// affected: fixed lists one release per line, ascending.
func teamcityAffected(v versions.Version, fixed []string) string {
	for _, f := range fixed {
		fv, _ := versions.ParseVersion(f)
		if c := versions.Compare(v, fv); c < 0 {
			return f // an older line, or this one before its fix
		} else if v.Branch() == fv.Branch() {
			return "" // this line, fixed
		}
	}
	return ""
}

// teamcityRPC2 asks an administrator's tokens with /RPC2 appended, by GET
// (CVE-2023-42793).
func teamcityRPC2(ctx context.Context, env *engine.Env) {
	tokens := env.Target.ResolveReference(&url.URL{Path: "/app/rest/users/id:1/tokens"}).String()
	direct, err := env.HTTP.Get(ctx, tokens)
	// Refused: 401, or (to a browser) a redirect to sign in.
	if st := direct.Response.StatusCode; err != nil || (st != http.StatusUnauthorized && st != http.StatusForbidden && (st < 300 || st >= 400)) {
		return
	}
	probe := tokens + "/RPC2"
	ex, err := env.HTTP.Get(ctx, probe)
	if err != nil || ex.Response.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(string(ex.Body), "POST") {
		return
	}
	ev := ex.Evidence()
	ev.Payload = "/app/rest/users/id:1/tokens/RPC2"
	ev.Highlight = "POST"
	ev.Related = append(ev.Related, direct.Exchange("Without /RPC2, refused"))
	ev.Data = map[string]string{"shown": "an administrator's token path with /RPC2 appended was answered by the REST API (" +
		ex.Response.Status + ", POST allowed: a POST creates the token) without credentials; without /RPC2 it was refused (" +
		direct.Response.Status + ")"}
	env.Emit(finding.Finding{RuleID: ruleTeamCityRPC2, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: probe, Method: http.MethodGet}, Evidence: ev})
}

// teamcityRes asks the diagnostics page through /res/../ (CVE-2024-27199).
func teamcityRes(ctx context.Context, env *engine.Env) {
	direct, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/admin/diagnostic.jsp"}).String())
	if err != nil || direct.Response.StatusCode == http.StatusOK {
		return // open anyway, or not reachable
	}
	const path = "/res/../admin/diagnostic.jsp"
	req, err := rawRequest(ctx, env, http.MethodGet, path, "")
	if err != nil {
		return
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("diagnosticDetails")) {
		return
	}
	ev := ex.Evidence()
	ev.Payload = path
	ev.Highlight = "diagnosticDetails"
	ev.Data = map[string]string{"shown": "the diagnostics page was served through /res/../; /admin/diagnostic.jsp itself " +
		"was refused (" + direct.Response.Status + ")"}
	u := env.Target.ResolveReference(&url.URL{Path: "/"}).String() + strings.TrimPrefix(path, "/")
	env.Emit(finding.Finding{RuleID: ruleTeamCityTraversal, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
}

// teamcityJSP asks the REST API through a missing page's jsp
// (CVE-2024-27198).
func teamcityJSP(ctx context.Context, env *engine.Env) {
	rest := env.Target.ResolveReference(&url.URL{Path: "/app/rest/server"}).String()
	direct, err := env.HTTP.Get(ctx, rest)
	if err != nil || direct.Response.StatusCode == http.StatusOK {
		return // open anyway, or not reachable: not a bypass
	}
	missing := "/yw" + strings.ToLower(inject.Letters(10))
	probe := env.Target.ResolveReference(&url.URL{Path: missing, RawQuery: "jsp=/app/rest/server;.jsp"}).String()
	ex, err := env.HTTP.Get(ctx, probe)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return
	}
	m := teamcityServer.FindSubmatch(ex.Body)
	if m == nil {
		return
	}
	ev := ex.Evidence()
	ev.Payload = missing + "?jsp=/app/rest/server;.jsp"
	ev.Highlight = string(m[0])
	ev.Data = map[string]string{"version": string(m[1]),
		"shown": "the REST API's server description was served through a missing page's jsp parameter; /app/rest/server " +
			"itself was refused (" + direct.Response.Status + ")"}
	env.Emit(finding.Finding{RuleID: ruleTeamCityBypass, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: probe, Method: http.MethodGet, Parameter: "jsp", ParameterIn: "query"},
		Evidence: ev})
}
