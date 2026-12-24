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
	"net/url"
	"regexp"
	"sort"
	"strconv"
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
	// maxForms bounds the multipart forms tried, on their own budget: a
	// site's JSON bodies don't use theirs up.
	maxForms = 3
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
// A body with a member whose value is a property path ("theme.color")
// and another for a value is also sent each path shape a setter by path
// has followed to Object.prototype, ending in exposedHeaders, with the
// header name as the value: "__proto__.exposedHeaders" (dot-prop before
// 5.1.1, CVE-2020-8116; set-value before 2.0.1, CVE-2019-10747; object-path
// before 0.11.5, CVE-2020-15256), "constructor.prototype.exposedHeaders",
// the same as an array, and as an array of arrays, whose ["__proto__"]
// passes a check for the string and still names it (set-value before
// 3.0.3 and 4.0.1, CVE-2021-23440; object-path before 0.11.6,
// CVE-2021-23434; dset before 3.1.4, CVE-2024-21529). They're undone with
// the same path and null. A multipart form is sent with a field named
// "__proto__.exposedHeaders", then "constructor.prototype.exposedHeaders"
// (express-fileupload with parseNested before 1.1.9, CVE-2020-7699, follows
// the dots of field names), undone with the field empty. A body with a
// dotted key ({"theme.color": ...}) gets "__proto__.exposedHeaders", then
// "constructor.prototype.exposedHeaders", as a member (flat's unflatten,
// CVE-2020-36632; dot-object, CVE-2019-10793); a JSON Patch an "add" at
// /__proto__/exposedHeaders, then /constructor/prototype/exposedHeaders
// (fast-json-patch, CVE-2021-4279); both undone with an empty value.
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
		Writes:        true,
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
		if test(ctx, env, p, probes) || testPaths(ctx, env, p, probes) || testDotted(ctx, env, p, probes) {
			return nil // one is enough: the process is shared
		}
	}
	for _, p := range patchBodies(env) {
		if ctx.Err() != nil || tried == maxBodies {
			break
		}
		tried++
		if testPatch(ctx, env, p, probes) {
			return nil
		}
	}
	forms := 0
	for _, p := range multipartForms(env) {
		if ctx.Err() != nil || forms == maxForms {
			break
		}
		forms++
		for _, field := range protoFields {
			if testMultipart(ctx, env, p, probes, field) {
				return nil
			}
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

// protoFields are the multipart field names a parser of nested names
// follows to Object.prototype (express-fileupload with parseNested before
// 1.1.9, CVE-2020-7699: 1.1.8 skipped "__proto__", not
// "constructor.prototype").
var protoFields = []string{"__proto__.exposedHeaders", "constructor.prototype.exposedHeaders"}

// multipartForms returns one point for each multipart form seen (by method
// and URL), leaving out those that would do harm.
func multipartForms(env *engine.Env) []inject.Point {
	seen := map[string]bool{}
	var out []inject.Point
	for _, p := range facts.InjectionPoints(env) {
		if !p.Multipart || p.Body == nil {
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

// testMultipart sends p's form with a field named protoField holding the
// header name, looks for it on the probes, and undoes it with the field
// empty (an empty exposedHeaders names nothing).
func testMultipart(ctx context.Context, env *engine.Env, p inject.Point, probes []probe, protoField string) bool {
	header := "X-Yawast-" + strings.ToLower(inject.Letters(8))
	q := p
	q.Body = url.Values{}
	for k, v := range p.Body {
		q.Body[k] = v
	}
	q.Body.Set(protoField, "")
	q.Name, q.Location = protoField, inject.LocMultipart
	sendField := func(ctx context.Context, value string) (*httpx.Exchange, error) {
		req, err := q.Build(ctx, value, inject.Replace)
		if err != nil {
			return nil, err
		}
		return env.HTTP.Do(req)
	}
	sent, err := sendField(ctx, header)
	if err != nil {
		return false
	}
	defer func() {
		rctx := context.WithoutCancel(ctx)
		if _, err := sendField(rctx, ""); err != nil {
			env.Note("undoing the prototype pollution test failed: " + err.Error())
			return
		}
		for _, pr := range probes {
			if ex, err := get(rctx, env, pr.url); err == nil && exposes(ex, header) {
				env.Note(pr.url + " still shows the prototype pollution test after it was undone; restart the application")
			}
		}
	}()
	for _, pr := range probes {
		ex, err := get(ctx, env, pr.url)
		if err != nil || !exposes(ex, header) {
			continue
		}
		ev := sent.Evidence()
		ev.Payload = protoField + "=" + header + " (a multipart field)"
		ev.Data = map[string]string{"checked_at": pr.url, "sent_to": p.Method + " " + p.URL.String(),
			"how": "after the form was sent with a field named " + protoField + ", " + pr.url + " named " + header +
				" in Access-Control-Expose-Headers, as the cors middleware does with an exposedHeaders option it " +
				"finds on Object.prototype: the application parses nested field names, and followed this one to " +
				"Object.prototype"}
		env.Emit(finding.Finding{RuleID: ruleServer, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: protoField,
				ParameterIn: string(inject.LocMultipart)}, Evidence: ev})
		return true
	}
	return false
}

// dottedFields are members naming a property path by their key: a body of
// dotted keys made nested (flat's unflatten before 5.0.1, CVE-2020-36632;
// dot-object before 2.1.3, CVE-2019-10793).
var dottedFields = []string{"__proto__.exposedHeaders", "constructor.prototype.exposedHeaders"}

// testDotted adds each of dottedFields, holding the header name, to p's
// body when the body already has a dotted key, looks for it on the probes,
// and undoes it with an empty value.
func testDotted(ctx context.Context, env *engine.Env, p inject.Point, probes []probe) bool {
	var doc map[string]json.RawMessage
	if json.Unmarshal(p.JSON, &doc) != nil {
		return false
	}
	dotted := false
	for k := range doc {
		dotted = dotted || strings.Contains(strings.Trim(k, "."), ".")
	}
	if !dotted {
		return false
	}
	for _, field := range dottedFields {
		body := func(value string) []byte {
			d := make(map[string]json.RawMessage, len(doc)+1)
			for k, v := range doc {
				d[k] = v
			}
			d[field] = json.RawMessage(value)
			out, _ := json.Marshal(d)
			return out
		}
		if testBody(ctx, env, p, probes, body, `"`+field+`"`, field) {
			return true
		}
	}
	return false
}

// patchBodies returns one point for each request seen with a JSON Patch
// body (RFC 6902: an array of operations with op and path).
func patchBodies(env *engine.Env) []inject.Point {
	seen := map[string]bool{}
	var out []inject.Point
	for _, p := range facts.InjectionPoints(env) {
		if p.Location != inject.LocJSON || !bytes.HasPrefix(bytes.TrimSpace(p.JSON), []byte("[")) {
			continue
		}
		var ops []map[string]json.RawMessage
		if json.Unmarshal(p.JSON, &ops) != nil || len(ops) == 0 || ops[0]["op"] == nil || ops[0]["path"] == nil {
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

// patchPaths are the JSON Pointers to exposedHeaders on Object.prototype a
// patch adds to: fast-json-patch before 3.1.1 refused "__proto__" and not
// "constructor/prototype" (CVE-2021-4279).
var patchPaths = []string{"/__proto__/exposedHeaders", "/constructor/prototype/exposedHeaders"}

// testPatch sends p a JSON Patch adding the header name at each of
// patchPaths, looks for it on the probes, and undoes it with an empty value.
func testPatch(ctx context.Context, env *engine.Env, p inject.Point, probes []probe) bool {
	for _, path := range patchPaths {
		body := func(value string) []byte {
			return []byte(`[{"op":"add","path":"` + path + `","value":` + value + `}]`)
		}
		if testBody(ctx, env, p, probes, body, `{"op": "add", "path": "`+path+`"}`, "path") {
			return true
		}
	}
	return false
}

// testBody sends p the body built with the header name as its value, looks
// for the header on the probes, and undoes it with the body built with an
// empty value (an exposedHeaders of "" names nothing).
func testBody(ctx context.Context, env *engine.Env, p inject.Point, probes []probe, body func(string) []byte,
	shown, param string) bool {
	header := "X-Yawast-" + strings.ToLower(inject.Letters(8))
	sent, err := send(ctx, env, p, body(strconv.Quote(header)))
	if err != nil {
		return false
	}
	defer func() {
		rctx := context.WithoutCancel(ctx)
		_, _ = send(rctx, env, p, body("[]")) // as testPath's: a setter skipping falsy values sets it
		if _, err := send(rctx, env, p, body(`""`)); err != nil {
			env.Note("undoing the prototype pollution test failed: " + err.Error())
			return
		}
		for _, pr := range probes {
			if ex, err := get(rctx, env, pr.url); err == nil && exposes(ex, header) {
				env.Note(pr.url + " still shows the prototype pollution test after it was undone; restart the application")
			}
		}
	}()
	for _, pr := range probes {
		ex, err := get(ctx, env, pr.url)
		if err != nil || !exposes(ex, header) {
			continue
		}
		ev := sent.Evidence()
		ev.Payload = shown + `: "` + header + `"`
		ev.Data = map[string]string{"checked_at": pr.url, "sent_to": p.Method + " " + p.URL.String(),
			"how": "after the body was sent " + shown + " with a header name, " + pr.url + " named " + header +
				" in Access-Control-Expose-Headers, as the cors middleware does with an exposedHeaders option it finds " +
				"on Object.prototype: the application followed the path to Object.prototype, which every object of " +
				"its process inherits"}
		env.Emit(finding.Finding{RuleID: ruleServer, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: param, ParameterIn: string(inject.LocJSON)},
			Evidence: ev})
		return true
	}
	return false
}

// pathLike is a sample value that names a property path: "theme.color".
// or a JSON Pointer: "/theme/color".
var pathLike = regexp.MustCompile(`^(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|(?:/[\w$-]+)+)$`)

// pathShapes are the paths to exposedHeaders on Object.prototype tried
// through a setter by path, as JSON values.
var pathShapes = []string{
	`"__proto__.exposedHeaders"`,
	`"constructor.prototype.exposedHeaders"`,
	// Arrays of arrays before the plain array: a setter that refuses
	// "__proto__" as its last step only (json-pointer 0.6.1) gives the
	// object a prototype of its own for ["__proto__", ...], and a path
	// tried after reaches that, not Object.prototype.
	`[["__proto__"],"exposedHeaders"]`,
	`[["constructor"],["prototype"],"exposedHeaders"]`,
	`["__proto__","exposedHeaders"]`,
	// JSON Pointers: as strings (json-pointer, fast-json-patch), and as an
	// array from the root whose ["__proto__"] passes jsonpointer's check
	// before 5.0.0 (CVE-2021-23807).
	`"/__proto__/exposedHeaders"`,
	`"/constructor/prototype/exposedHeaders"`,
	`["",["__proto__"],"exposedHeaders"]`,
}

// maxPathPairs bounds the (path member, value member) pairs tried a body.
const maxPathPairs = 2

// testPaths looks for a setter by path in p's body: a member whose value
// is a property path and another member for the value. Each path shape is
// sent with the header name as the value, then looked for on the probes,
// and undone with null.
func testPaths(ctx context.Context, env *engine.Env, p inject.Point, probes []probe) bool {
	var doc map[string]json.RawMessage
	if json.Unmarshal(p.JSON, &doc) != nil {
		return false
	}
	var paths, values []string
	for k, raw := range doc {
		var v string
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		if pathLike.MatchString(v) {
			paths = append(paths, k)
		}
		values = append(values, k)
	}
	sort.Strings(paths)
	sort.Strings(values)
	pairs := 0
	for _, pk := range paths {
		for _, vk := range values {
			if vk == pk || pairs >= maxPathPairs {
				continue
			}
			pairs++
			for _, shape := range pathShapes {
				if ctx.Err() != nil {
					return false
				}
				if testPath(ctx, env, p, probes, doc, pk, vk, shape) {
					return true
				}
			}
		}
	}
	return false
}

// testPath sends p's body with pk set to the path shape and vk to the
// header name, looks for the header on the probes, and undoes it with null.
func testPath(ctx context.Context, env *engine.Env, p inject.Point, probes []probe, doc map[string]json.RawMessage,
	pk, vk, shape string) bool {
	header := "X-Yawast-" + strings.ToLower(inject.Letters(8))
	body := func(value string) []byte {
		d := make(map[string]json.RawMessage, len(doc))
		for k, v := range doc {
			d[k] = v
		}
		d[pk], d[vk] = json.RawMessage(shape), json.RawMessage(value)
		out, _ := json.Marshal(d)
		return out
	}
	sent, err := send(ctx, env, p, body(strconv.Quote(header)))
	if err != nil {
		return false
	}
	defer func() {
		rctx := context.WithoutCancel(ctx)
		// An empty array first (cors names nothing for it; a setter that
		// skips a falsy value, undefsafe, still sets it), then null.
		_, _ = send(rctx, env, p, body("[]"))
		if _, err := send(rctx, env, p, body("null")); err != nil {
			env.Note("undoing the prototype pollution test failed: " + err.Error())
			return
		}
		for _, pr := range probes {
			if ex, err := get(rctx, env, pr.url); err == nil && exposes(ex, header) {
				env.Note(pr.url + " still shows the prototype pollution test after it was undone; restart the application")
			}
		}
	}()
	for _, pr := range probes {
		ex, err := get(ctx, env, pr.url)
		if err != nil || !exposes(ex, header) {
			continue
		}
		ev := sent.Evidence()
		ev.Payload = `"` + pk + `": ` + shape + `, "` + vk + `": "` + header + `"`
		ev.Data = map[string]string{"checked_at": pr.url, "sent_to": p.Method + " " + p.URL.String(),
			"how": "after " + pk + " was sent the path " + shape + " and " + vk + " a header name, " + pr.url +
				" named " + header + " in Access-Control-Expose-Headers, as the cors middleware does with an " +
				"exposedHeaders option it finds on Object.prototype: the application sets a value at the path it's " +
				"given, and followed it to Object.prototype, which every object of its process inherits"}
		env.Emit(finding.Finding{RuleID: ruleServer, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: pk, ParameterIn: string(inject.LocJSON)},
			Evidence: ev})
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
