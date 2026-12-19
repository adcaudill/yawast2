package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(NextChat{}) }

const ruleNextChatCORS = "app.nextchat.cve-2023-49785"

// nextChatConfig is NextChat's own /api/config: a fetch of it, through
// the proxy, is what only the proxy could show.
const nextChatConfig = `"needCode"`

// NextChat checks NextChat (ChatGPT-Next-Web) for CVE-2023-49785 (through
// 2.11.2): its /api/cors/<scheme>/<host>/<path> route fetches any URL for
// anyone and answers with it, so anyone makes the server send requests to
// what it can reach (internal services, cloud metadata), and serves
// pages on its origin (XSS).
//
// On NextChat (its title), it asks /api/cors/ for NextChat's own
// /api/config, at the target's address and at localhost:3000 (the default
// port inside its container): the configuration's JSON answered through
// the route, where the target's own /api/cors answer is otherwise the
// application's page, is the finding. GET requests only. Later releases
// answer the application's page.
type NextChat struct{}

func (NextChat) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.nextchat",
		Name: "NextChat open proxy (CVE-2023-49785)",
		Description: "On NextChat, asks /api/cors/ for NextChat's own /api/config (at its address and at localhost:3000): " +
			"the configuration answered through the route means it fetches any URL for anyone. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "nextchat", "ai", "ssrf"},
		Rules:         []string{ruleNextChatCORS},
	}
}

func (NextChat) Run(ctx context.Context, env *engine.Env) error {
	home, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !strings.Contains(string(home.Body), "<title>NextChat") && !strings.Contains(string(home.Body), "ChatGPT Next Web") {
		return nil
	}
	scheme := env.Target.Scheme
	for _, host := range []string{env.Target.Host, "localhost:3000"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		probe := env.Target.ResolveReference(&url.URL{Path: "/"}).String() + "api/cors/" + scheme + "/" + host + "/api/config"
		ex, err := env.HTTP.Get(ctx, probe)
		if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(string(ex.Body), nextChatConfig) {
			continue
		}
		emitNextChat(env, ex, probe, scheme+"://"+host+"/api/config")
		return nil
	}
	return nil
}

func emitNextChat(env *engine.Env, ex *httpx.Exchange, probe, fetched string) {
	ev := ex.Evidence()
	ev.Highlight = nextChatConfig
	ev.Data = map[string]string{"fetched": fetched,
		"shown": "/api/cors/ fetched " + fetched + " (NextChat's own configuration) and answered with it: it fetches any URL for anyone"}
	env.Emit(finding.Finding{RuleID: ruleNextChatCORS, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: probe, Method: http.MethodGet, Parameter: "path", ParameterIn: "path"}, Evidence: ev})
}
