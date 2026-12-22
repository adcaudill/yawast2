// Package ssrf detects blind server-side request forgery out of band: an
// input that holds a URL or a host is given an out-of-band host, and the
// server's lookup or request of it is reported.
package ssrf

import (
	"context"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.ssrf"

// Check gives inputs that hold a URL or a host (by name: url, link, src,
// callback, webhook, feed, image, proxy, host, ...; or by value) an
// out-of-band host: http://<host>/, and the host alone where the value had
// no scheme (a server that adds one). A server that fetches it (HTTP) is
// reported certain; one that only looks it up (DNS), firm: a validator may
// resolve names it never fetches, or egress may be blocked after the
// lookup. Each payload has a host of its own, so a hit names the input and
// the form, however late it comes (a job fetching a webhook). It needs an
// out-of-band session (--oob); without one, it sends nothing.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.ssrf",
		Name: "Server-side request forgery",
		Description: "Gives inputs that hold a URL or a host the target's own pages (directly and through the loopback " +
			"address, with filter bypasses), file: URLs, the clouds' metadata indexes, and a closed local port, reporting what " +
			"only a fetch could show; with --oob, an out-of-band host, in inputs and in the headers servers fetch or look up " +
			"(Referer, the forwarding headers, X-Wap-Profile), reported when the server looks it up or fetches it.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "ssrf", "oob"},
		Rules:         []string{rule, ruleMetadata},
	}
}

var (
	// urlName names an input that holds a URL or a host.
	urlName = regexp.MustCompile(`(?i)ur[il]|link|href|src|source|dest|target|callback|webhook|hook|feed|rss|image|img|avatar|` +
		`icon|logo|picture|photo|proxy|fetch|load|import|remote|host|domain|site|endpoint|server|address|uri|path$`)
	// urlValue is a value that is a URL or a host name.
	urlValue  = regexp.MustCompile(`(?i)^(?:https?:)?//[^\s/]|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:/\S*)?$`)
	hasScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
)

// candidate reports whether a point holds a URL or a host.
func candidate(p inject.Point) bool {
	return urlName.MatchString(p.Name) || urlValue.MatchString(strings.TrimSpace(p.Value))
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.OOB != nil {
		headerProbes(ctx, env)
	}
	cans := canaries(env)
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || !candidate(p) {
			continue
		}
		// In band: what only a server that fetched the URL could show.
		inband(ctx, env, p, cans)
		if env.Settings.OOB == nil {
			continue
		}
		forms := []string{"url"}
		if v := strings.TrimSpace(p.Value); v != "" && !hasScheme.MatchString(v) && !strings.HasPrefix(v, "//") {
			forms = append(forms, "host")
		}
		for _, form := range forms {
			probe(ctx, env, p, form)
		}
	}
	return nil
}

// probe sends one payload (a URL, or a bare host) with a host of its own.
func probe(ctx context.Context, env *engine.Env, p inject.Point, form string) {
	sent := &inject.OOBProbe{}
	var payload string
	host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
		return finding.Finding{
			RuleID: rule, Confidence: inject.OOBConfidence(is),
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"form": form}),
		}, true
	})
	if !ok {
		return
	}
	payload = "http://" + host + "/"
	if form == "host" {
		payload = host
	}
	req, err := p.Build(ctx, payload, inject.Replace)
	if err != nil {
		return
	}
	if ex, err := env.HTTP.Do(req); err == nil {
		sent.Sent(ex)
	}
}
