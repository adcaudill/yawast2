package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/stack"
)

func init() { engine.Register(TomcatVersion{}) }

var tomcatBanner = regexp.MustCompile(`Apache Tomcat/\d+\.\d+(?:\.\d+)?`)

// TomcatVersion provokes Apache Tomcat's default error pages, which show its
// version, in ways a site's custom 404 page does not cover: an unknown HTTP
// verb, an Accept header nothing can satisfy (406), a missing .jsp page,
// and (at --level intrusive) a bodiless POST to the root.
//
// Error responses are published as facts.ErrorPages, so software.versions
// judges the version, and a banner is reported as version disclosure.
type TomcatVersion struct{}

func (TomcatVersion) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.tomcat-version",
		Name: "Tomcat version from error pages",
		Description: "Requests that make Apache Tomcat answer with its default error page (unknown verb, " +
			"unacceptable Accept, missing JSP; a POST at --level intrusive) to read its version.",
		Phase:         engine.PhaseDiscovery,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "java")},
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Sends a POST to the root, whose error page can name the version."}},
		Tags:          []string{"apps", "tomcat"},
		Rules:         []string{ruleErrorVersion},
	}
}

type tomcatProbe struct {
	name, method, path string
	header             http.Header
}

func (TomcatVersion) Run(ctx context.Context, env *engine.Env) error {
	root := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: "/"}
	// A fixed name per host, so the request (and any finding) is the same
	// every scan.
	sum := sha256.Sum256([]byte(env.Target.Host))
	probes := []tomcatProbe{
		{"unknown verb", "YAWAST", "/", nil},
		{"unacceptable Accept", http.MethodGet, "/", http.Header{"Accept": {"application/pkcs8"}, "Accept-Encoding": {"*;q=0"}}},
		{"missing JSP", http.MethodGet, "/yawast-" + hex.EncodeToString(sum[:6]) + ".jsp", nil},
	}
	if env.Allows(engine.Intrusive) {
		probes = append(probes, tomcatProbe{"POST to root", http.MethodPost, "/", nil})
	}

	reported := false
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, p.method, root.ResolveReference(&url.URL{Path: p.path}).String(), http.NoBody)
		if err != nil {
			continue
		}
		for k, v := range p.header {
			req.Header[k] = v
		}
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode < 400 {
			continue
		}
		engine.Append(env.KB, facts.ErrorPages, ex)
		if !reported {
			reported = reportBanner(env, root, ex, tomcatBanner, "tomcat", map[string]string{"probe": p.name})
		}
	}
	return nil
}
