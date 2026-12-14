package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HTTPSAPI{}) }

const ruleAPIRedirect = "http.https.api-redirect"

// maxAPIRedirectProbes bounds the API endpoints requested over plain HTTP.
const maxAPIRedirectProbes = 3

// HTTPSAPI finds API endpoints that answer plain HTTP with a redirect to
// HTTPS (ASVS V4.1.2): a browser follows it before sending anything that
// matters, but an API client has sent its request, token and body
// included, in the clear by the time it reads the redirect, and many
// follow it, so the mistake goes unnoticed. APIs should refuse plain HTTP.
type HTTPSAPI struct{}

func (HTTPSAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.https-api",
		Name:          "API endpoints redirecting HTTP to HTTPS",
		Description:   "Requests a few of the site's API endpoints over plain HTTP, and reports those that redirect to HTTPS instead of refusing.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"transport", "deployment"},
		Rules:         []string{ruleAPIRedirect},
	}
}

func (HTTPSAPI) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	if t.Scheme != "https" || (t.Port() != "" && t.Port() != securePort) {
		return nil
	}
	var paths []string
	seen := map[string]bool{}
	add := func(u *url.URL) {
		if u == nil || !strings.EqualFold(u.Host, t.Host) || seen[u.Path] || len(paths) >= maxAPIRedirectProbes {
			return
		}
		seen[u.Path] = true
		paths = append(paths, u.RequestURI())
	}
	for _, ex := range pages(env) {
		if strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") {
			add(ex.Request.URL)
		}
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method == http.MethodGet {
			if u, err := url.Parse(r.URL); err == nil {
				add(u)
			}
		}
	}
	var redirected []string
	var first string
	for _, p := range paths {
		plain := &url.URL{Scheme: "http", Host: hostPort(t.Hostname(), plainPort, "80")}
		u, err := plain.Parse(p)
		if err != nil {
			continue
		}
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			continue
		}
		if s := ex.Response.StatusCode; s >= 300 && s < 400 {
			if loc, err := u.Parse(ex.Response.Header.Get("Location")); err == nil && loc.Scheme == "https" {
				redirected = append(redirected, u.String())
				if first == "" {
					first = u.String()
				}
			}
		}
	}
	if len(redirected) > 0 {
		env.Emit(finding.Finding{RuleID: ruleAPIRedirect, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: first, Method: http.MethodGet}, Key: "api-redirect",
			Evidence: finding.Evidence{Data: map[string]string{"endpoints": strings.Join(redirected, ", ")}}})
	}
	return nil
}
