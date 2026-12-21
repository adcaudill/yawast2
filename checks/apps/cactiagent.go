package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CactiAgent{}) }

const ruleCactiAgent = "app.cacti.cve-2022-46169"

var (
	cactiVersion      = regexp.MustCompile(`^\s*(1\.\d+\.\d+)\s*$`)
	cactiUnauthorized = "You are not authorized to use this service"
)

// CactiAgent checks Cacti for CVE-2022-46169 (before 1.2.23): its
// remote_agent.php, meant for Cacti's own pollers, takes the address in
// X-Forwarded-For as the caller's, so anyone passes as the local poller;
// its polldata action then puts poller_id into a shell command
// unescaped, for data sources run by the script server, and anyone runs
// commands on the server.
//
// Where Cacti names its release (include/cacti_version) and it's before
// 1.2.23, the check asks remote_agent.php for poll data (a data source
// that doesn't exist, so nothing runs) as it is, refused, and with
// X-Forwarded-For: 127.0.0.1: answered means the agent is open to anyone,
// and the release puts poller_id in the command. GET requests only.
// 1.2.23 escapes poller_id; it still trusts the header unless
// proxy_headers is set, which isn't reported.
type CactiAgent struct{}

func (CactiAgent) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.cacti-remote-agent",
		Name: "Cacti remote agent command injection (CVE-2022-46169)",
		Description: "On Cacti before 1.2.23 (include/cacti_version), asks remote_agent.php for poll data with and " +
			"without X-Forwarded-For: 127.0.0.1: answered only with it, anyone passes as the poller and reaches the " +
			"poller_id command injection. Nothing runs (the data source asked for doesn't exist).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "cacti", "php", "rce", "auth-bypass"},
		Rules:         []string{ruleCactiAgent},
	}
}

func (CactiAgent) Run(ctx context.Context, env *engine.Env) error {
	bases := []string{"/", "/cacti/"}
	if p := env.Target.Path; p != "" && p != "/" && strings.HasSuffix(p, "/") {
		bases = append([]string{p}, bases...)
	}
	for _, base := range bases {
		if err := ctx.Err(); err != nil {
			return err
		}
		vex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: base + "include/cacti_version"}).String())
		if err != nil || vex.Response.StatusCode != http.StatusOK {
			continue
		}
		m := cactiVersion.FindStringSubmatch(string(vex.Body))
		if m == nil {
			continue
		}
		v, ok := versions.ParseVersion(m[1])
		fixed, _ := versions.ParseVersion("1.2.23")
		if !ok || versions.Compare(v, fixed) >= 0 {
			return nil
		}
		agent := env.Target.ResolveReference(&url.URL{Path: base + "remote_agent.php",
			RawQuery: "action=polldata&host_id=0&poller_id=1&local_data_ids%5B%5D=0"}).String()
		plain, err := env.HTTP.Get(ctx, agent)
		if err != nil || !strings.Contains(string(plain.Body), cactiUnauthorized) {
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, agent, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		forged, err := env.HTTP.Do(req)
		if err != nil || forged.Response.StatusCode != http.StatusOK || strings.Contains(string(forged.Body), cactiUnauthorized) ||
			strings.Contains(string(forged.Body), "FATAL") {
			return nil
		}
		ev := forged.Evidence()
		ev.Label = "With X-Forwarded-For: 127.0.0.1, answered"
		ev.Payload = "X-Forwarded-For: 127.0.0.1"
		ev.Related = append(ev.Related, plain.Exchange("Without it, refused"), vex.Exchange("The release"))
		ev.Data = map[string]string{"version": m[1],
			"shown": "Cacti " + m[1] + " (before 1.2.23) answered remote_agent.php's poll data with X-Forwarded-For: " +
				"127.0.0.1 and refused it without: anyone passes as the poller, and this release puts poller_id in a " +
				"shell command unescaped"}
		env.Emit(finding.Finding{RuleID: ruleCactiAgent, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: agent, Method: http.MethodGet, Parameter: "X-Forwarded-For", ParameterIn: "header"},
			Evidence: ev})
		return nil
	}
	return nil
}
