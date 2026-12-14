package web

import (
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HostRouting{}) }

const ruleHostRouting = "http.host-header.routing"

// HostRouting checks for routing-based SSRF: a front end (load balancer,
// reverse proxy, CDN) that sends each request to the host its Host header
// names. With Host: example.com the target's page comes back as IANA's
// example domain; with the metadata service's address as the host, the
// cloud's metadata index; with --oob, the out-of-band host is connected to.
// Anyone can then reach internal hosts through the front end by naming
// them.
type HostRouting struct{}

func (HostRouting) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.host-routing",
		Name: "Routing-based SSRF (Host header)",
		Description: "Requests the target with another host in the Host header, and reports the front end fetching that " +
			"host: an outside page, a cloud metadata index, or (with --oob) an out-of-band host.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"headers", "proxy", "ssrf"},
		Rules:         []string{ruleHostRouting, ruleCloudMetadata},
	}
}

// withHost requests path on the target with Host set to host.
func withHost(ctx context.Context, env *engine.Env, path, host string) (*httpx.Exchange, error) {
	u := *env.Target
	u.Path, u.RawPath, u.RawQuery = path, "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	return env.HTTP.Do(req)
}

func (HostRouting) Run(ctx context.Context, env *engine.Env) error {
	// What the target answers anyway, for its own host and one that's
	// nobody's.
	var seen string
	if ex, err := env.HTTP.Get(ctx, env.Target.String()); err == nil {
		seen += string(ex.Body)
	}
	if ex, err := withHost(ctx, env, "/", inject.Letters(10)+".invalid"); err == nil {
		seen += string(ex.Body)
	}
	emit := func(rule string, ex *httpx.Exchange, host, highlight string, data map[string]string) {
		ev := ex.Evidence()
		ev.Payload, ev.Highlight, ev.Data = "Host: "+host, highlight, data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet, Parameter: "Host", ParameterIn: string(inject.LocHeader)},
			Evidence: ev})
	}

	// Each outside page by its host (on unrelated hosting, so a CDN that
	// serves one of them doesn't count).
	first := inject.OutsidePages[0]
	if ex := fetchesAll(seen, func(out inject.Outside) *httpx.Exchange {
		if ex, err := withHost(ctx, env, "/", out.Host); err == nil && out.Has.MatchString(string(ex.Body)) {
			return ex
		}
		return nil
	}); ex != nil {
		emit(ruleHostRouting, ex, first.Host, first.Has.FindString(string(ex.Body)), map[string]string{
			"technique": "outside page", "fetched": outsideURLs(),
			"how": "with the Host header naming each of " + outsideURLs() + " (on unrelated hosting), the target answered " +
				"with that site's page, which its own and an unknown host's lack"})
	}
	for _, m := range inject.MetadataServices {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if m.Shows(seen) {
			continue
		}
		mu, err := url.Parse(m.URL)
		if err != nil {
			continue
		}
		if ex, err := withHost(ctx, env, mu.Path, mu.Host); err == nil && m.Shows(string(ex.Body)) {
			emit(ruleCloudMetadata, ex, mu.Host, m.Has[0].FindString(string(ex.Body)), map[string]string{
				"provider": m.Provider, "technique": "Host header routing",
				"how": "asked for " + mu.Path + " with Host: " + mu.Host + ", the front end answered with the cloud's instance metadata index"})
			break
		}
	}

	if env.Settings.OOB == nil {
		return nil
	}
	sent := &inject.OOBProbe{}
	var payload string
	host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
		return finding.Finding{RuleID: ruleHostRouting, Confidence: inject.OOBConfidence(is),
			Location: finding.Location{URL: env.Target.String(), Method: http.MethodGet, Parameter: "Host", ParameterIn: string(inject.LocHeader)},
			Evidence: inject.OOBEvidence(sent, payload, is, nil)}, true
	})
	if !ok {
		return nil
	}
	payload = "Host: " + host
	if ex, err := withHost(ctx, env, "/", host); err == nil {
		sent.Sent(ex)
	}
	return nil
}
