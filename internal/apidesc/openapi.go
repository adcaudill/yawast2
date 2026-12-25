// Package apidesc turns API descriptions into injection points: OpenAPI
// (and Swagger 2.0) documents, and GraphQL schemas from introspection. A
// scanner that knows an API only from its description can then test it like
// any crawled page.
package apidesc

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math"
	"mime/multipart"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Limits on what one document yields.
const (
	maxOperations   = 200
	maxSchemaDepth  = 6
	maxProperties   = 25
	maxRefsFollowed = 200
)

// OpenAPI is what was learned from an OpenAPI or Swagger document.
type OpenAPI struct {
	Version string // the openapi or swagger field
	Title   string
	Base    *url.URL // the server URL operations are relative to
	// Operations counts the operations described; Tested those turned into
	// requests (GET, POST, PUT, PATCH, and DELETE, on the target's site).
	Operations, Tested int
	// Skipped explains operations left out, by reason.
	Skipped map[string]int
	Points  []inject.Point
	// Ops are the operations that could be built as requests (those with
	// nothing to inject too), with their security and responses.
	Ops []Operation
	// Placeholder is the server host the document named, when it can't be
	// a real site (dvwa.test, api.example.com) and the document's own host
	// was used instead.
	Placeholder string
}

// placeholderHost reports whether host can't be a real site: the names
// reserved for examples and tests (RFC 2606 and 6761), and this machine.
// A document that names one (DVWA's servers: http://dvwa.test) was written
// for wherever it's served from.
func placeholderHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	for _, suffix := range []string{".test", ".example", ".invalid", ".localhost", ".local"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	for _, d := range []string{"example.com", "example.net", "example.org"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" || strings.ContainsAny(h, "{}")
}

// ParseOpenAPI reads an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML)
// served at docURL, and returns injection points for its GET, POST, PUT,
// PATCH, and DELETE operations on the same host as docURL (HEAD and
// OPTIONS add nothing to GET). Each point's Context holds the operation's
// ID and summary, so the scan can leave out operations that look
// destructive (inject.Hazard: all DELETE operations, and others named like
// deleting, paying, or changing passwords). Values come from the
// document's examples, defaults, and enums, or are made up by type. It returns nil, nil when body is not such a
// document.
func ParseOpenAPI(docURL *url.URL, body []byte) (*OpenAPI, error) {
	return parseOpenAPI(docURL, body, false)
}

// ParseOpenAPIAt reads an OpenAPI document that was not fetched from the
// target (a file in the repository, given with --openapi) for the target:
// its server's path is kept, and its scheme and host are the target's,
// since a document usually names production while CI scans staging.
func ParseOpenAPIAt(target *url.URL, body []byte) (*OpenAPI, error) {
	return parseOpenAPI(target, body, true)
}

func parseOpenAPI(docURL *url.URL, body []byte, rebase bool) (*OpenAPI, error) {
	doc := decodeDocument(body)
	if doc == nil {
		return nil, nil // not a document
	}
	version, v2 := str(doc["openapi"]), false
	if version == "" {
		version, v2 = str(doc["swagger"]), true
		if version == "2" { // swagger: 2.0, unquoted in YAML
			version = "2.0"
		}
	}
	paths, _ := doc["paths"].(map[string]any)
	if (!strings.HasPrefix(version, "3.") && version != "2.0") || paths == nil {
		return nil, nil
	}
	r := &resolver{doc: doc}
	out := &OpenAPI{Version: version, Skipped: map[string]int{}}
	if info, ok := doc["info"].(map[string]any); ok {
		out.Title = str(info["title"])
	}
	base, err := baseURL(docURL, doc, v2)
	if err != nil {
		return nil, err
	}
	if !rebase && !strings.EqualFold(base.Host, docURL.Host) && placeholderHost(base.Host) {
		out.Placeholder, rebase = base.Host, true
	}
	if rebase {
		base.Scheme, base.Host = docURL.Scheme, docURL.Host
	}
	out.Base = base
	if !strings.EqualFold(base.Host, docURL.Host) {
		out.Skipped["server on another host ("+base.Host+")"] = len(paths)
		return out, nil
	}

	names := make([]string, 0, len(paths))
	for p := range paths {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, path := range names {
		item, _ := r.deref(paths[path]).(map[string]any)
		shared := params(r, item["parameters"])
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			out.Operations++
			switch {
			case method == "head" || method == "options":
				out.Skipped[strings.ToUpper(method)+" operations"]++
				continue
			case out.Tested >= maxOperations:
				out.Skipped["over the limit of operations"]++
				continue
			}
			ps := mergeParams(shared, params(r, op["parameters"]))
			pts, built, why := operationPoints(r, base, path, strings.ToUpper(method), ps, op, v2, docURL.String())
			if built != nil {
				id := str(op["operationId"])
				if id == "" {
					id = strings.ToUpper(method) + " " + path
				}
				out.Ops = append(out.Ops, Operation{ID: id, Method: strings.ToUpper(method), Path: path, URL: built.url,
					ContentType: built.contentType, Body: []byte(built.body), Auth: security(r, doc, op, v2),
					Response: responseShape(doc, op, v2)})
			}
			if why != "" {
				out.Skipped[why]++
				continue
			}
			out.Tested++
			var context []string
			for _, k := range []string{"operationId", "summary"} {
				if v := str(op[k]); v != "" {
					context = append(context, v)
				}
			}
			for i := range pts {
				pts[i].Context = context
			}
			out.Points = append(out.Points, pts...)
		}
	}
	return out, nil
}

// baseURL is the URL operation paths are appended to: the first server
// (OpenAPI 3, its variables at their defaults) or host and basePath
// (Swagger 2), resolved against the document's URL.
func baseURL(docURL *url.URL, doc map[string]any, v2 bool) (*url.URL, error) {
	raw := "/"
	if v2 {
		if bp := str(doc["basePath"]); bp != "" {
			raw = bp
		}
		if host := str(doc["host"]); host != "" {
			scheme := docURL.Scheme
			if schemes, ok := doc["schemes"].([]any); ok && len(schemes) > 0 && !containsStr(schemes, scheme) {
				scheme = str(schemes[0])
			}
			raw = scheme + "://" + host + raw
		}
	} else if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
		if s, ok := servers[0].(map[string]any); ok {
			raw = str(s["url"])
			vars, _ := s["variables"].(map[string]any)
			for name, v := range vars {
				if m, ok := v.(map[string]any); ok {
					raw = strings.ReplaceAll(raw, "{"+name+"}", str(m["default"]))
				}
			}
		}
	}
	u, err := docURL.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("server URL %q: %w", raw, err)
	}
	u.RawQuery, u.Fragment = "", ""
	return u, nil
}

type param struct {
	name, in string
	required bool
	value    any
	schema   any
}

// params reads a parameter list, resolving references.
func params(r *resolver, v any) []param {
	list, _ := v.([]any)
	var out []param
	for _, el := range list {
		m, ok := r.deref(el).(map[string]any)
		if !ok || str(m["name"]) == "" {
			continue
		}
		p := param{name: str(m["name"]), in: str(m["in"]), required: m["required"] == true, schema: m}
		if m["schema"] != nil {
			p.schema = m["schema"]
		}
		switch {
		case m["example"] != nil:
			p.value = m["example"]
		case m["schema"] != nil:
			p.value = r.example(m["schema"], 0)
		default: // Swagger 2: the schema fields are on the parameter
			p.value = r.example(m, 0)
		}
		out = append(out, p)
	}
	return out
}

// mergeParams combines path-level and operation parameters; the operation's
// override those with the same name and location.
func mergeParams(shared, own []param) []param {
	out := append([]param{}, own...)
	for _, s := range shared {
		dup := false
		for _, o := range own {
			if o.name == s.name && o.in == s.in {
				dup = true
			}
		}
		if !dup {
			out = append(out, s)
		}
	}
	return out
}

var pathParam = regexp.MustCompile(`\{([^}/]+)\}`)

// operationPoints builds the operation's request and returns its points, or
// why it was left out.
// builtRequest is an operation's request, at its examples.
type builtRequest struct {
	url               *url.URL
	contentType, body string
}

func operationPoints(r *resolver, base *url.URL, path, method string, ps []param, op map[string]any, v2 bool, source string) ([]inject.Point, *builtRequest, string) {
	values := map[string]string{}
	q := url.Values{}
	form := url.Values{}
	var jsonBody any
	rules := map[string]fieldrule.Rule{} // by location and name
	for _, p := range ps {
		switch p.in {
		case "body":
			r.rules(p.schema, nil, 0, rules)
		default:
			if s, ok := r.peek(p.schema); ok {
				loc := map[string]inject.Location{"path": inject.LocPath, "query": inject.LocQuery, "formData": inject.LocForm}[p.in]
				rules[string(loc)+" "+p.name] = withRequired(fieldrule.FromSchema(s), p.required)
			}
		}
		switch p.in {
		case "path":
			values[p.name] = scalarString(p.value)
		case "query":
			q.Set(p.name, scalarString(p.value))
		case "formData":
			form.Set(p.name, scalarString(p.value))
		case "body":
			jsonBody = p.value
		}
	}
	missing := false
	full := pathParam.ReplaceAllStringFunc(path, func(m string) string {
		v, ok := values[m[1:len(m)-1]]
		if !ok || v == "" {
			missing = true
			v = "1"
		}
		return url.PathEscape(v)
	})
	if missing {
		return nil, nil, "path parameters without a value"
	}

	contentType, body := "", ""
	if !v2 {
		if rb, ok := r.deref(op["requestBody"]).(map[string]any); ok {
			content, _ := rb["content"].(map[string]any)
			ct, media := pickMedia(content)
			if ct == "" && rb["required"] == true {
				return nil, nil, "request bodies of unsupported types"
			}
			if ct != "" {
				m, _ := media.(map[string]any)
				r.rules(m["schema"], nil, 0, rules)
				var v any
				if m["example"] != nil {
					v = m["example"]
				} else {
					v = r.example(m["schema"], 0)
				}
				switch ct {
				case "application/x-www-form-urlencoded":
					if obj, ok := v.(map[string]any); ok {
						for k, x := range obj {
							form.Set(k, scalarString(x))
						}
					}
				case "multipart/form-data":
					fields, files := multipartFields(r, m["schema"], v)
					b, mct, err := multipartRequest(fields, files)
					if err != nil {
						return nil, nil, "request bodies that could not be built"
					}
					contentType, body = mct, b
				case "application/xml":
					contentType, body = "application/xml", toXML(xmlRootName(r, m["schema"]), v)
				default:
					jsonBody = v
				}
			}
		}
	}
	switch {
	case body != "":
	case jsonBody != nil:
		b, err := json.Marshal(jsonable(jsonBody))
		if err != nil {
			return nil, nil, "request bodies that could not be built"
		}
		contentType, body = "application/json", string(b)
	case len(form) > 0:
		contentType, body = "application/x-www-form-urlencoded", form.Encode()
	}

	u := *base
	prefix := strings.TrimSuffix(base.Path, "/") + "/"
	u.Path = prefix + strings.TrimPrefix(full, "/")
	u.RawPath = ""
	u.RawQuery = q.Encode()
	pts := inject.FromRequest(method, &u, contentType, body, nil, "openapi@"+source)
	pts = append(pts, pathPoints(method, &u, prefix+strings.TrimPrefix(path, "/"), values, contentType, body, source)...)
	for i, p := range pts {
		k := string(p.Location) + " " + p.Name
		if rule, ok := rules[k]; ok {
			pts[i].Rule = rule
		} else if p.Location == inject.LocJSON || p.Location == inject.LocForm || p.Location == inject.LocMultipart {
			pts[i].Rule = rules["body "+p.Name]
		}
	}
	built := &builtRequest{url: &u, contentType: contentType, body: body}
	if len(pts) == 0 {
		return nil, built, "operations with nothing to inject"
	}
	return pts, built, ""
}

var wholeParam = regexp.MustCompile(`^\{([^}/]+)\}$`)

// pathPoints returns a point for each path parameter that is a whole
// segment of the path template (/orders/{id}; not /files/{name}.json).
func pathPoints(method string, u *url.URL, template string, values map[string]string, contentType, body, source string) []inject.Point {
	base := inject.Point{Method: method, URL: u, Location: inject.LocPath, Source: "openapi@" + source}
	switch contentType {
	case "application/json":
		base.JSON = []byte(body)
	case "application/x-www-form-urlencoded":
		base.Body, _ = url.ParseQuery(body)
	case "application/xml":
		base.XML = []byte(body)
	default:
		if strings.HasPrefix(contentType, "multipart/") {
			// The path point resends the operation's other points' body.
			for _, p := range inject.FromRequest(method, u, contentType, body, nil, "") {
				base.Body, base.Files, base.Multipart = p.Body, p.Files, p.Multipart
				break
			}
		}
	}
	var out []inject.Point
	for i, seg := range strings.Split(template, "/") {
		if m := wholeParam.FindStringSubmatch(seg); m != nil {
			p := base
			p.Name, p.Value, p.Segment = m[1], values[m[1]], i
			out = append(out, p)
		}
	}
	return out
}

// pickMedia chooses the request body type to send: JSON, then a form,
// multipart, or XML.
func pickMedia(content map[string]any) (string, any) {
	keys := make([]string, 0, len(content))
	for k := range content {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if mt := strings.ToLower(strings.TrimSpace(strings.Split(k, ";")[0])); mt == "application/json" || strings.HasSuffix(mt, "+json") {
			return "application/json", content[k]
		}
	}
	for _, ct := range []string{"application/x-www-form-urlencoded", "multipart/form-data"} {
		if m, ok := content[ct]; ok {
			return ct, m
		}
	}
	for _, k := range keys {
		if mt := strings.ToLower(strings.TrimSpace(strings.Split(k, ";")[0])); mt == "application/xml" || mt == "text/xml" || strings.HasSuffix(mt, "+xml") {
			return "application/xml", content[k]
		}
	}
	return "", nil
}

// multipartFields splits an example object into text fields and the names
// of file fields (format binary).
func multipartFields(r *resolver, schema, v any) (url.Values, []string) {
	props := map[string]any{}
	if s, ok := r.deref(schema).(map[string]any); ok {
		props, _ = s["properties"].(map[string]any)
	}
	fields := url.Values{}
	var files []string
	obj, _ := v.(map[string]any)
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if ps, ok := r.deref(props[k]).(map[string]any); ok && str(ps["format"]) == "binary" {
			files = append(files, k)
			continue
		}
		fields.Set(k, scalarString(obj[k]))
	}
	return fields, files
}

// multipartRequest encodes a multipart body, with a small text file for
// each file field.
func multipartRequest(fields url.Values, files []string) (string, string, error) {
	var buf strings.Builder
	w := multipart.NewWriter(&buf)
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := w.WriteField(k, fields.Get(k)); err != nil {
			return "", "", err
		}
	}
	for _, f := range files {
		part, err := w.CreateFormFile(f, "test.txt")
		if err != nil {
			return "", "", err
		}
		_, _ = part.Write([]byte("test\n"))
	}
	if err := w.Close(); err != nil {
		return "", "", err
	}
	return buf.String(), w.FormDataContentType(), nil
}

// xmlRootName names an XML body's root element: the schema's xml.name, or
// the name of the schema it references, or "request".
func xmlRootName(r *resolver, schema any) string {
	name := "request"
	if m, ok := schema.(map[string]any); ok {
		if ref, ok := m["$ref"].(string); ok {
			name = ref[strings.LastIndexByte(ref, '/')+1:]
		}
	}
	if s, ok := r.deref(schema).(map[string]any); ok {
		if x, ok := s["xml"].(map[string]any); ok && str(x["name"]) != "" {
			name = str(x["name"])
		}
	}
	return name
}

// toXML renders an example value as XML: objects as child elements (sorted),
// arrays as repeated elements.
func toXML(name string, v any) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	writeXML(&b, name, jsonable(v), 0)
	return b.String()
}

func writeXML(b *strings.Builder, name string, v any, depth int) {
	if depth > maxSchemaDepth {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, el := range x {
			writeXML(b, name, el, depth+1)
		}
		return
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("<" + name + ">")
		for _, k := range keys {
			writeXML(b, k, x[k], depth+1)
		}
		b.WriteString("</" + name + ">")
		return
	}
	var esc strings.Builder
	_ = xml.EscapeText(&esc, []byte(scalarString(v)))
	b.WriteString("<" + name + ">" + esc.String() + "</" + name + ">")
}

// resolver follows local references (#/components/..., #/definitions/...).
type resolver struct {
	doc  map[string]any
	refs int
}

func (r *resolver) deref(v any) any {
	for range 10 {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, ok := m["$ref"].(string)
		if !ok {
			return v
		}
		r.refs++
		if r.refs > maxRefsFollowed || !strings.HasPrefix(ref, "#/") {
			return nil
		}
		var cur any = r.doc
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			cm, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = cm[part]
		}
		v = cur
	}
	return nil
}

// peek is deref for a schema already followed once: it doesn't count
// toward the document's limit.
func (r *resolver) peek(v any) (map[string]any, bool) {
	n := r.refs
	r.refs = 0
	defer func() { r.refs = n }()
	s, ok := r.deref(v).(map[string]any)
	return s, ok
}

// rules collects what a body's fields take, by "body " and the name
// inject gives each (inject.PathString).
func (r *resolver) rules(v any, path []any, depth int, out map[string]fieldrule.Rule) {
	s, ok := r.peek(v)
	if !ok || depth > maxSchemaDepth || len(out) > maxProperties*maxSchemaDepth {
		return
	}
	for _, k := range []string{"allOf", "oneOf", "anyOf"} {
		alts, _ := s[k].([]any)
		for i, part := range alts {
			if k == "allOf" || i == 0 { // example takes the first alternative
				r.rules(part, path, depth+1, out)
			}
		}
	}
	props, _ := s["properties"].(map[string]any)
	required := map[string]bool{}
	if list, ok := s["required"].([]any); ok {
		for _, n := range list {
			required[str(n)] = true
		}
	}
	for name, prop := range props {
		at := append(append([]any{}, path...), name)
		if ps, ok := r.peek(prop); ok {
			if rule := withRequired(fieldrule.FromSchema(ps), required[name]); rule.Type != "" || rule.Limits() || rule.Required {
				out["body "+inject.PathString(at)] = rule
			}
		}
		r.rules(prop, at, depth+1, out)
	}
	if s["items"] != nil {
		at := append(append([]any{}, path...), 0)
		if is, ok := r.peek(s["items"]); ok {
			if rule := fieldrule.FromSchema(is); rule.Limits() {
				out["body "+inject.PathString(at)] = rule
			}
		}
		r.rules(s["items"], at, depth+1, out)
	}
}

func withRequired(r fieldrule.Rule, required bool) fieldrule.Rule {
	r.Required = required
	return r
}

// example makes a value for a schema: its example, default, or first enum
// value, or one made up from its type.
func (r *resolver) example(v any, depth int) any {
	s, ok := r.deref(v).(map[string]any)
	if !ok || depth > maxSchemaDepth {
		return nil
	}
	for _, k := range []string{"example", "default"} {
		if x, ok := s[k]; ok && x != nil {
			if l, isList := x.([]any); isList && len(l) == 0 {
				continue // an empty list has nothing in it to test
			}
			return x
		}
	}
	if enum, ok := s["enum"].([]any); ok && len(enum) > 0 {
		return enum[0]
	}
	if all, ok := s["allOf"].([]any); ok {
		merged := map[string]any{}
		for _, part := range all {
			if m, ok := r.example(part, depth+1).(map[string]any); ok {
				for k, x := range m {
					merged[k] = x
				}
			}
		}
		return merged
	}
	for _, k := range []string{"oneOf", "anyOf"} {
		if alts, ok := s[k].([]any); ok && len(alts) > 0 {
			return r.example(alts[0], depth+1)
		}
	}
	typ := str(s["type"])
	if list, ok := s["type"].([]any); ok && len(list) > 0 { // OpenAPI 3.1: type: [string, "null"]
		typ = str(list[0])
	}
	if typ == "" {
		switch {
		case s["properties"] != nil:
			typ = "object"
		case s["items"] != nil:
			typ = "array"
		}
	}
	switch typ {
	case "object":
		props, _ := s["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		// The required ones first: past maxProperties they're left out, and
		// a body without one is refused.
		req := map[string]bool{}
		if list, ok := s["required"].([]any); ok {
			for _, k := range list {
				req[str(k)] = true
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			if req[keys[i]] != req[keys[j]] {
				return req[keys[i]]
			}
			return keys[i] < keys[j]
		})
		out := map[string]any{}
		for i, k := range keys {
			if i >= maxProperties {
				break
			}
			if x := r.example(props[k], depth+1); x != nil {
				out[k] = x
			}
		}
		return out
	case "array":
		if x := r.example(s["items"], depth+1); x != nil {
			return []any{x}
		}
		if str(s["pattern"]) != "" { // on the list, meant of its items
			return []any{fitPattern(s, "test")}
		}
		return []any{}
	case "integer", "number":
		rule := fieldrule.FromSchema(s)
		guess := "1"
		if typ == "number" && rule.Step == 0 {
			guess = "1.5"
		}
		n, err := strconv.ParseFloat(rule.Fit(guess), 64)
		if err != nil {
			return 1
		}
		if n == math.Trunc(n) && math.Abs(n) < 1e15 {
			return int(n)
		}
		return n
	case "boolean":
		return true
	case "string":
		switch str(s["format"]) {
		case "email":
			return "user@example.com"
		case "uuid":
			return "00000000-0000-4000-8000-000000000001"
		case "date":
			return "2024-01-01"
		case "date-time":
			return "2024-01-01T00:00:00Z"
		case "uri", "url":
			return "https://example.com/"
		case "binary", "byte":
			return "dGVzdA=="
		}
		return fitPattern(s, "test")
	}
	return nil
}

// fitPattern is a value for a string schema: guess, or one that fits its
// rule. A pattern without anchors (\d+) may match anywhere in a value, so
// the rule doesn't hold values to it, but what's sent is best a whole match.
func fitPattern(s map[string]any, guess string) string {
	r := fieldrule.FromSchema(s)
	if p := str(s["pattern"]); r.Pattern == "" && p != "" {
		r.Type, r.Pattern = "", p
	}
	return r.Fit(guess)
}

// jsonable converts YAML-decoded values (which may use map[any]any) to
// values encoding/json accepts.
func jsonable(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = jsonable(e)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[fmt.Sprint(k)] = jsonable(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = jsonable(e)
		}
		return out
	}
	return v
}

func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return "test"
	case string:
		return x
	case []any:
		if len(x) > 0 {
			return scalarString(x[0])
		}
		return "test"
	case map[string]any, map[any]any:
		b, _ := json.Marshal(jsonable(x))
		return string(b)
	}
	return fmt.Sprint(v)
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func containsStr(list []any, s string) bool {
	for _, x := range list {
		if str(x) == s {
			return true
		}
	}
	return false
}

// decodeDocument reads a JSON or YAML document. JSON is read as JSON: YAML
// parsers reject some of its escapes (PHP's json_encode writes "\/" for
// every slash), though JSON is meant to be YAML.
func decodeDocument(body []byte) map[string]any {
	var doc map[string]any
	if t := bytes.TrimLeft(body, "\ufeff \t\r\n"); len(t) > 0 && t[0] == '{' {
		if json.Unmarshal(t, &doc) == nil && doc != nil {
			return doc
		}
	}
	if yaml.Unmarshal(body, &doc) != nil {
		return nil
	}
	return doc
}
