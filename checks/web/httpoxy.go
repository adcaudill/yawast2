package web

import (
	"context"
	"net/http"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Httpoxy{}) }

const ruleHttpoxy = "http.httpoxy"

// maxHttpoxyPages bounds the pages requested with a Proxy header.
const maxHttpoxyPages = 5

// Httpoxy checks for httpoxy (CVE-2016-5385 and its kin): CGI and
// CGI-like servers pass a request's Proxy header to the application as
// HTTP_PROXY, which HTTP clients take as the proxy for their own outbound
// requests. The check sends Proxy: http://<host>/ with an out-of-band host
// on the target and a few crawled pages, and reports the server connecting
// to it (looking it up only: firm). It needs --oob; without it, it sends
// nothing.
type Httpoxy struct{}

func (Httpoxy) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.httpoxy",
		Name: "Httpoxy (Proxy header taken as HTTP_PROXY)",
		Description: "Sends a Proxy header naming an out-of-band host, and reports the server sending its own requests " +
			"through it (needs --oob).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"headers", "proxy", "oob"},
		Rules:         []string{ruleHttpoxy},
	}
}

func (Httpoxy) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.OOB == nil {
		return nil
	}
	urls := []string{env.Target.String()}
	seen := map[string]bool{env.Target.Path: true}
	for _, ex := range pages(env) {
		if len(urls) >= maxHttpoxyPages {
			break
		}
		if ex.Request.Method == http.MethodGet && ex.Response.StatusCode < 500 && !seen[ex.Request.URL.Path] {
			seen[ex.Request.URL.Path] = true
			urls = append(urls, ex.Request.URL.String())
		}
	}
	for _, u := range urls {
		if err := ctx.Err(); err != nil {
			return err
		}
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{RuleID: ruleHttpoxy, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: u, Method: http.MethodGet, Parameter: "Proxy", ParameterIn: string(inject.LocHeader)},
				Evidence: inject.OOBEvidence(sent, payload, is, nil)}, true
		})
		if !ok {
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		payload = "Proxy: http://" + host + "/"
		req.Header.Set("Proxy", "http://"+host+"/")
		if ex, err := env.HTTP.Do(req); err == nil {
			sent.Sent(ex)
		}
	}
	return nil
}
