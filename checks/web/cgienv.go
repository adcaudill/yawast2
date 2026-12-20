package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CGIEnv{}) }

const ruleCGIEnv = "http.cgi-env"

// maxCGIEnvPages bounds the CGI pages asked.
const maxCGIEnvPages = 10

// ldDebugHelp is the list glibc's dynamic loader prints for
// LD_DEBUG=help, before it exits (its first line, "Valid options for the
// LD_DEBUG environment variable are:", a server may take for a header).
var ldDebugHelp = regexp.MustCompile(`(?m)^\s*libs\s+display library search paths\s*$[\s\S]{0,200}^\s*reloc\s+display relocation processing`)

// CGIEnv checks CGI programs for request parameters that become their
// environment: GoAhead before 3.6.5 (CVE-2017-17562) sets one variable per
// query parameter, LD_PRELOAD among them, so a posted shared library
// (LD_PRELOAD=/proc/self/fd/0) runs in the CGI. Exploited widely, on
// embedded devices.
//
// Each collected page that is a CGI program (under /cgi-bin/, or named
// .cgi, .pl, .sh) is asked with ?LD_DEBUG=help: the loader's help, which
// it prints in place of running the program, in the answer is the
// finding. Nothing runs but the loader.
type CGIEnv struct{}

func (CGIEnv) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cgi-env",
		Name: "CGI environment from request parameters (GoAhead CVE-2017-17562)",
		Description: "Asks CGI programs with ?LD_DEBUG=help: the dynamic loader's help in the answer means request parameters " +
			"become the program's environment, LD_PRELOAD included.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"http", "cgi", "rce", "goahead"},
		Rules:         []string{ruleCGIEnv},
	}
}

func (CGIEnv) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	asked := 0
	for _, ex := range pages(env) {
		if asked >= maxCGIEnvPages {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		u := *ex.Request.URL
		u.RawQuery, u.Fragment = "", ""
		if seen[u.String()] || !cgiPath(u.Path) || ldDebugHelp.Match(ex.Body) {
			continue
		}
		page := u.String()
		seen[page] = true
		asked++
		r, err := env.HTTP.Get(ctx, page+"?LD_DEBUG=help")
		if err != nil || !ldDebugHelp.Match(r.Body) {
			continue
		}
		ev := r.Evidence()
		ev.Payload = "?LD_DEBUG=help"
		ev.Highlight = string(ldDebugHelp.Find(r.Body))
		ev.Data = map[string]string{"shown": "the CGI program's answer was the dynamic loader's help for LD_DEBUG=help: the " +
			"query parameter became its environment, as LD_PRELOAD would (a library posted as the body then runs)"}
		env.Emit(finding.Finding{RuleID: ruleCGIEnv, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: page, Method: http.MethodGet, Parameter: "LD_DEBUG", ParameterIn: "query"}, Evidence: ev})
	}
	return nil
}

// cgiPath reports whether p names a CGI program.
func cgiPath(p string) bool {
	p = strings.ToLower(p)
	return strings.Contains(p, "/cgi-bin/") || strings.HasSuffix(p, ".cgi") || strings.HasSuffix(p, ".pl") || strings.HasSuffix(p, ".sh")
}
