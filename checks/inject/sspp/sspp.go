// Package sspp detects server-side prototype pollution: a JSON body whose
// "__proto__" member the application merges into Object.prototype, which
// every object in the process then inherits from.
package sspp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const ruleServer = "inject.prototype-pollution.server"

// maxBodies bounds the requests with JSON bodies tried; maxProbes, the
// JSON pages a pollution is looked for on.
const (
	maxBodies = 5
	maxProbes = 3
)

// spaces is the indentation the pollution asks for: Express up to 4.17
// indents its JSON responses by the "json spaces" setting, which an app
// that doesn't set it looks up on Object.prototype. Seven is unusual, and
// stays valid JSON (whitespace only), so the app's clients still read its
// answers.
const spaces = 7

// Check sends each request seen with a JSON body (up to maxBodies), with a
// "__proto__" member added that sets two properties nothing else uses:
//
//   - exposedHeaders, a header name of yawast's own: the cors middleware
//     (Express's usual CORS package) reads its options on every request, and
//     one it wasn't given from Object.prototype, then names it in
//     Access-Control-Expose-Headers (any Express, 5 too);
//   - "json spaces", 7: Express up to 4.17 indents JSON answers by it.
//
// Then it fetches pages the application served (up to maxProbes, JSON ones
// first, with an Origin): its header name in Access-Control-Expose-Headers,
// or a JSON page compact before now indented by seven spaces, shows the
// member reached Object.prototype, and every object of the application's
// process inherits what's put there (properties that grant access, change
// what the application runs, or stop it). It sends exposedHeaders null
// and "json spaces" 0 the same way at once after, and checks the pages are
// as they were.
//
// The change lasts until the application restarts (or the reset is sent):
// it runs only at --level dangerous, for test systems.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.prototype-pollution-server",
		Name: "Server-side prototype pollution",
		Description: "At --level dangerous, for test systems: adds \"__proto__\" with a header name of yawast's own as " +
			"exposedHeaders, and \"json spaces\": 7, to requests with JSON bodies, and reports pages that then name the " +
			"header in Access-Control-Expose-Headers (the cors middleware) or come back indented by seven spaces " +
			"(Express up to 4.17); sets both back after.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Dangerous,
		Tags:          []string{"injection", "javascript"},
		Rules:         []string{ruleServer},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	probes := probePages(ctx, env)
	if len(probes) == 0 {
		return nil
	}
	tried := 0
	for _, p := range bodies(env) {
		if ctx.Err() != nil || tried == maxBodies {
			break
		}
		tried++
		if test(ctx, env, p, probes) {
			return nil // one is enough: the process is shared
		}
	}
	return nil
}

// bodies returns one injection point for each request seen with a JSON
// object body (by method and URL), leaving out those that would do harm
// (deleting, signing out).
func bodies(env *engine.Env) []inject.Point {
	seen := map[string]bool{}
	var out []inject.Point
	for _, p := range facts.InjectionPoints(env) {
		if p.Location != inject.LocJSON || len(p.JSON) == 0 || !bytes.HasPrefix(bytes.TrimSpace(p.JSON), []byte("{")) {
			continue
		}
		k := p.Method + " " + p.URL.String()
		if seen[k] || !env.AllowsPoint(p) || inject.HazardOf(p.Method, p.URL, inject.Signals{Labels: p.Context}).Found() {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

// indentRe finds a JSON document's indentation: the spaces before its
// first member.
var indentRe = regexp.MustCompile(`^\s*[\[{]\r?\n( *)\S`)

// indent is the indentation of a JSON document: 0 when it's on one line.
func indent(body []byte) int {
	if m := indentRe.FindSubmatch(body); m != nil {
		return len(m[1])
	}
	return 0
}

// probe is a page fetched to see the pollution: compact says it's a JSON
// document on one line, with members to indent.
type probe struct {
	url     string
	compact bool
}

// origin is sent with the probes, so a CORS middleware answers as for
// another site's script.
const origin = "https://yawast.example"

func get(ctx context.Context, env *engine.Env, u string) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", origin)
	return env.HTTP.Do(req)
}

// probePages returns GET pages seen answering 200, JSON ones first, up to
// maxProbes, each fetched again now.
func probePages(ctx context.Context, env *engine.Env) []probe {
	var jsonPages, others []string
	seen := map[string]bool{}
	pages := engine.Slice(env.KB, facts.Pages)
	if root, ok := engine.Get(env.KB, facts.Root); ok {
		pages = append(pages, root)
	}
	for _, ex := range pages {
		if ex == nil || ex.Request == nil || ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		u := ex.Request.URL.String()
		if seen[u] {
			continue
		}
		seen[u] = true
		if strings.Contains(ex.Response.Header.Get("Content-Type"), "json") {
			jsonPages = append(jsonPages, u)
		} else {
			others = append(others, u)
		}
	}
	var out []probe
	for _, u := range append(jsonPages, others...) {
		if len(out) == maxProbes || ctx.Err() != nil {
			break
		}
		now, err := get(ctx, env, u)
		if err != nil || now.Response.StatusCode != http.StatusOK {
			continue
		}
		b := bytes.TrimSpace(now.Body)
		compact := strings.Contains(now.Response.Header.Get("Content-Type"), "json") && indent(now.Body) == 0 &&
			len(b) > 1 && (b[0] == '{' || b[0] == '[') && bytes.ContainsAny(b[1:], ",:")
		out = append(out, probe{url: u, compact: compact})
	}
	return out
}

// withProto returns body with a "__proto__" member setting the members of
// set (raw JSON values).
func withProto(body []byte, set string) []byte {
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	doc["__proto__"] = json.RawMessage(set)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}

// pollution and reset are what's set through __proto__: the header name
// goes in pollution's %s.
const (
	pollution = `{"exposedHeaders":["%s"],"json spaces":7}`
	reset     = `{"exposedHeaders":null,"json spaces":0}`
)

func send(ctx context.Context, env *engine.Env, p inject.Point, body []byte) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range p.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	return env.HTTP.Do(req)
}

// exposes reports whether ex names header in Access-Control-Expose-Headers.
func exposes(ex *httpx.Exchange, header string) bool {
	for _, v := range ex.Response.Header.Values("Access-Control-Expose-Headers") {
		for _, h := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(h), header) {
				return true
			}
		}
	}
	return false
}

// test sends p's body with the pollution, and looks for it on the probes;
// the pollution is undone after either way.
func test(ctx context.Context, env *engine.Env, p inject.Point, probes []probe) bool {
	header := "X-Yawast-" + strings.ToLower(inject.Letters(8))
	polluted := withProto(p.JSON, fmt.Sprintf(pollution, header))
	if polluted == nil {
		return false
	}
	sent, err := send(ctx, env, p, polluted)
	if err != nil {
		return false
	}
	defer restore(context.WithoutCancel(ctx), env, p, probes, header)
	for _, pr := range probes {
		ex, err := get(ctx, env, pr.url)
		if err != nil {
			continue
		}
		how := ""
		switch {
		case exposes(ex, header):
			how = pr.url + " then named " + header + " in Access-Control-Expose-Headers, as the cors middleware does with " +
				"an exposedHeaders option it finds on Object.prototype"
		case pr.compact && indent(ex.Body) == spaces:
			how = pr.url + ", compact before, then came back indented by seven spaces, as Express does with a " +
				"\"json spaces\" setting it finds on Object.prototype"
		default:
			continue
		}
		ev := sent.Evidence()
		ev.Payload = `"__proto__": ` + fmt.Sprintf(pollution, header)
		ev.Data = map[string]string{"checked_at": pr.url, "sent_to": p.Method + " " + p.URL.String(),
			"how": "after a JSON body with a \"__proto__\" member was sent, " + how + ": the member was merged into " +
				"Object.prototype, which every object of the application's process inherits"}
		env.Emit(finding.Finding{RuleID: ruleServer, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method}, Evidence: ev})
		return true
	}
	return false
}

// restore sends p's body setting both properties back through __proto__
// (exposedHeaders null adds no header; "json spaces" 0 indents nothing),
// and notes a probe still showing the pollution after.
func restore(ctx context.Context, env *engine.Env, p inject.Point, probes []probe, header string) {
	b := withProto(p.JSON, reset)
	if b == nil {
		return
	}
	if _, err := send(ctx, env, p, b); err != nil {
		env.Note("undoing the prototype pollution test failed: " + err.Error())
		return
	}
	for _, pr := range probes {
		if ex, err := get(ctx, env, pr.url); err == nil && (exposes(ex, header) || pr.compact && indent(ex.Body) != 0) {
			env.Note(pr.url + " still shows the prototype pollution test after it was undone; restart the application")
		}
	}
}
