package apps

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Spring4Shell{}) }

const ruleSpring4Shell = "app.spring.cve-2022-22965"

// maxSpring4ShellEndpoints bounds the endpoints probed. One that isn't
// vulnerable costs two requests, and the check runs only where something
// shows Java, so a large site's endpoints are covered.
const maxSpring4ShellEndpoints = 60

// The parameters the probes add. Each gives a boolean property a value that
// can't be converted, so binding it fails (a 400) and nothing is set.
const (
	s4sClassLoader = "class.module.classLoader"
	s4sValve       = s4sClassLoader + ".resources.context.parent.pipeline.first"
	s4sInvalid     = "yawast" // not a boolean
)

// Spring4Shell checks for CVE-2022-22965: Spring Framework (5.3.0-5.3.17,
// 5.2.0-5.2.19) binds request parameters to a handler's object through
// class.module.classLoader on JDK 9 and later; deployed as a WAR on Tomcat,
// that reaches Tomcat's access log valve, which the public exploit
// reconfigures to write a JSP web shell.
//
// The check proves that whole path without changing anything. On each
// endpoint that answers normally, it adds one parameter at a time:
//
//  1. class.module.classLoader.DefaultAssertionStatus=yawast: binding
//     reaches the class loader, and the value isn't a boolean, so a
//     vulnerable Spring answers 400;
//  2. class.module.classLoader.<unknown>=1: an unknown property is ignored,
//     so this answers like the baseline;
//  3. ...resources.context.parent.pipeline.first.rotatable=yawast: through
//     Tomcat's web application class loader to the first valve of its
//     pipeline, the access log valve the exploit rewrites: 400;
//  4. ...pipeline.first.<unknown>=1: like the baseline.
//
// Every value is invalid or unknown, so no setting changes. Fixed Spring,
// JDK 8 (no class.module), Tomcat 9.0.62 and later (which cut the path to
// the valve), and Spring Boot's executable JAR (another class loader) all
// fail step 1 or 3; when only step 1 matches (Spring without the fix, but
// no route to the valve), the check notes it rather than reporting.
// Measured against a lab of all five (test/labs/spring4shell).
type Spring4Shell struct{}

func (Spring4Shell) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.spring4shell",
		Name: "Spring Framework RCE (Spring4Shell, CVE-2022-22965)",
		Description: "Adds parameters that bind, through class.module.classLoader, to Tomcat's access log valve " +
			"(with values that can't be set), showing whether the path the public exploit uses is open. " +
			"Changes nothing.",
		Phase:    engine.PhaseActive,
		Requires: []engine.Requirement{stack.Shows(stack.Language, "java")},
		// The path the check (and the public exploit) needs runs through
		// Tomcat's access log valve, which 8.5.78, 9.0.62, and 10.0.20 cut
		// off; the 10.1 milestones are kept in.
		Affects:       []engine.Affected{{Product: "apache_tomcat", Versions: []string{"<=8.5.77", "9.0.0 - 9.0.61", "10.0.0 - 10.0.19", "10.1.0"}}},
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Probes forms that send data, not only GET parameters."}},
		Tags:          []string{"apps", "java", "spring", "rce"},
		Rules:         []string{ruleSpring4Shell},
	}
}

// s4sEndpoint is a request to add parameters to.
type s4sEndpoint struct {
	method string
	url    *url.URL
	form   url.Values // nil: GET
	header http.Header
}

func (e s4sEndpoint) send(ctx context.Context, env *engine.Env, extra string) (*httpx.Exchange, error) {
	u := *e.url
	var body *strings.Reader
	if e.form == nil {
		if extra != "" {
			if u.RawQuery != "" {
				u.RawQuery += "&"
			}
			u.RawQuery += extra
		}
		body = strings.NewReader("")
	} else {
		b := e.form.Encode()
		if extra != "" {
			if b != "" {
				b += "&"
			}
			b += extra
		}
		body = strings.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, e.method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, vs := range e.header {
		req.Header[k] = vs
	}
	if e.form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return env.HTTP.Do(req)
}

// spring4ShellEndpoints returns the endpoints to probe: one per method and
// path of the scan's query and form injection points (forms only when
// idempotent, or at --level intrusive), then the target.
func spring4ShellEndpoints(env *engine.Env) []s4sEndpoint {
	var out []s4sEndpoint
	seen := map[string]bool{}
	add := func(e s4sEndpoint) {
		k := e.method + " " + e.url.Scheme + "://" + e.url.Host + e.url.Path
		if !seen[k] && len(out) < maxSpring4ShellEndpoints && strings.EqualFold(e.url.Host, env.Target.Host) && !otherLanguage(e.url.Path) {
			seen[k] = true
			out = append(out, e)
		}
	}
	for _, p := range engine.Slice(env.KB, facts.Points) {
		switch {
		case p.Location == inject.LocQuery && p.Method == http.MethodGet:
			add(s4sEndpoint{method: http.MethodGet, url: p.URL, header: p.Header})
		case p.Location == inject.LocForm && !p.Multipart && (p.Idempotent() || env.Allows(engine.Intrusive)):
			add(s4sEndpoint{method: p.Method, url: p.URL, form: p.Body, header: p.Header})
		}
	}
	add(s4sEndpoint{method: http.MethodGet, url: env.Target})
	return out
}

// otherLanguage reports whether a path's extension belongs to a language
// other than Java (.php, .aspx): Spring doesn't serve it.
func otherLanguage(path string) bool {
	langs := stack.ExtensionLanguages(path)
	return len(langs) > 0 && !slices.Contains(langs, "java")
}

func (Spring4Shell) Run(ctx context.Context, env *engine.Env) error {
	noted := false
	for _, e := range spring4ShellEndpoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		done, partial := probeSpring4Shell(ctx, env, e)
		if done {
			return nil
		}
		if partial && !noted {
			noted = true
			env.Note("request parameters bind to the class loader at " + e.url.Path + " (Spring Framework without the " +
				"CVE-2022-22965 fix, on JDK 9 or later), but not through it to Tomcat's access log valve, which the " +
				"public exploit needs (a Spring Boot JAR, Tomcat 9.0.62 or later, or another server); not reported")
		}
	}
	return nil
}

func isBadRequest(ex *httpx.Exchange) bool { return ex.Response.StatusCode == http.StatusBadRequest }

// probeSpring4Shell runs the probes on one endpoint. done reports a finding;
// partial, that binding reaches the class loader but not the valve.
func probeSpring4Shell(ctx context.Context, env *engine.Env, e s4sEndpoint) (done, partial bool) {
	base, err := e.send(ctx, env, "")
	if err != nil || base.Response.StatusCode >= 400 {
		return false, false
	}
	loader, err := e.send(ctx, env, s4sClassLoader+".DefaultAssertionStatus="+s4sInvalid)
	if err != nil || !isBadRequest(loader) {
		return false, false
	}
	unknownLoader, err1 := e.send(ctx, env, s4sClassLoader+"."+inject.Token(10)+"=1")
	valve, err2 := e.send(ctx, env, s4sValve+".rotatable="+s4sInvalid)
	unknownValve, err3 := e.send(ctx, env, s4sValve+"."+inject.Token(10)+"=1")
	if err1 != nil || err2 != nil || err3 != nil || unknownLoader.Response.StatusCode != base.Response.StatusCode {
		return false, false // the endpoint rejects any added parameter like this
	}
	if !isBadRequest(valve) || unknownValve.Response.StatusCode != base.Response.StatusCode {
		return false, true
	}
	ev := valve.Evidence()
	ev.Label = "Access log valve reached: an invalid value for its rotatable property (nothing is set)"
	ev.Payload = s4sValve + ".rotatable=" + s4sInvalid
	ev.Data = map[string]string{
		"how": "request parameters bind through class.module.classLoader to Tomcat's access log valve, the setting the " +
			"public exploit rewrites: an invalid value for a valve property, and for a class loader property, is " +
			"rejected (400), while unknown properties at both places are ignored like the baseline",
		"baseline_status": strconv.Itoa(base.Response.StatusCode),
	}
	ev.Related = []finding.Exchange{
		base.Exchange("Baseline"),
		loader.Exchange("Class loader reached: " + s4sClassLoader + ".DefaultAssertionStatus=" + s4sInvalid),
		unknownValve.Exchange("Control: an unknown valve property, ignored"),
	}
	env.Emit(finding.Finding{RuleID: ruleSpring4Shell, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: e.url.String(), Method: e.method, Parameter: s4sClassLoader,
			ParameterIn: map[bool]string{true: "query", false: "body-form"}[e.form == nil]},
		Evidence: ev})
	return true, false
}
