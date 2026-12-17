package mcpx

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/adcaudill/yawast2/internal/inject"
)

// maxProps bounds the arguments of one tool made into points.
const maxProps = 20

// Sample returns arguments to call a tool with: each property's default,
// first example, or first enum value, else a value its type and name suggest
// (a URL for url, a path for path, a number for an integer). Required
// objects and arrays get an empty one; optional ones are left out.
func Sample(t Tool) map[string]any {
	props, _ := t.InputSchema["properties"].(map[string]any)
	required := map[string]bool{}
	if rs, ok := t.InputSchema["required"].([]any); ok {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				required[s] = true
			}
		}
	}
	args := map[string]any{}
	for name, v := range props {
		schema, _ := v.(map[string]any)
		val, ok := sampleValue(name, schema)
		if !ok && !required[name] {
			continue
		}
		args[name] = val
	}
	return args
}

func sampleValue(name string, schema map[string]any) (any, bool) {
	if schema == nil {
		return "test", true
	}
	if d, ok := schema["default"]; ok && d != nil {
		return d, true
	}
	if ex, ok := schema["examples"].([]any); ok && len(ex) > 0 {
		return ex[0], true
	}
	if ex, ok := schema["example"]; ok && ex != nil {
		return ex, true
	}
	if en, ok := schema["enum"].([]any); ok && len(en) > 0 {
		return en[0], true
	}
	if c, ok := schema["const"]; ok {
		return c, true
	}
	typ := schemaType(schema)
	switch typ {
	case "integer":
		return 1, true
	case "number":
		return 1, true
	case "boolean":
		return false, true
	case "object":
		return map[string]any{}, false
	case "array":
		return []any{}, false
	case "null":
		return nil, false
	}
	format, _ := schema["format"].(string)
	return stringSample(name, format), true
}

// schemaType is a schema's type: its type, the first non-null type of a
// list, or the first type of an anyOf or oneOf (Pydantic's Optional).
func schemaType(schema map[string]any) string {
	switch t := schema["type"].(type) {
	case string:
		return t
	case []any:
		for _, el := range t {
			if s, ok := el.(string); ok && s != "null" {
				return s
			}
		}
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		if alts, ok := schema[key].([]any); ok {
			for _, a := range alts {
				if m, ok := a.(map[string]any); ok {
					if s := schemaType(m); s != "" && s != "null" {
						return s
					}
				}
			}
		}
	}
	return "string"
}

var (
	urlName   = regexp.MustCompile(`(?i)(^|_)(url|uri|link|href|endpoint|webhook|callback|feed|site)s?($|_)|Url$|Uri$`)
	pathName  = regexp.MustCompile(`(?i)(^|_)(path|file|filename|dir|directory|folder|doc|document|template|page)s?($|_)|Path$|File$`)
	hostName  = regexp.MustCompile(`(?i)(^|_)(host|hostname|domain|server|ip|address)($|_)|Host$`)
	emailName = regexp.MustCompile(`(?i)e-?mail`)
	idName    = regexp.MustCompile(`(?i)(^|_)id$|Id$`)
	// searchName is a search's argument: "e", the commonest letter, finds
	// something in nearly any collection, so a condition injected into the
	// search changes what comes back.
	searchName = regexp.MustCompile(`(?i)^(q|query|search|term|terms|keyword|keywords|filter|pattern|text_query|search_term)$`)
)

func stringSample(name, format string) string {
	switch {
	case format == "uri" || format == "url" || urlName.MatchString(name):
		return "https://example.com/"
	case format == "email" || emailName.MatchString(name):
		return "user@example.com"
	case format == "date":
		return "2026-01-01"
	case format == "date-time":
		return "2026-01-01T00:00:00Z"
	case format == "hostname" || hostName.MatchString(name):
		return "example.com"
	case pathName.MatchString(name):
		return "README.md"
	case idName.MatchString(name):
		return "1"
	case searchName.MatchString(name):
		return "e"
	}
	return "test"
}

// ToolPoints makes a tool's string and number arguments injection points:
// a tools/call for each, with the other arguments at their samples. A
// read-only tool's points are read-only (tested at every level); others are
// tested at the intrusive level, through the safety filter, which reads the
// tool's name and description. Destructive tools get none unless destructive
// (--destructive). Arguments mirrored
// in a header (x-mcp-header) are left out: the header must match the body,
// so a payload in one alone is refused.
func ToolPoints(c *Client, t Tool, source string, destructive bool) []inject.Point {
	safety := Classify(t)
	if safety == Destructive && !destructive {
		return nil
	}
	props, _ := t.InputSchema["properties"].(map[string]any)
	args := Sample(t)
	names := make([]string, 0, len(props))
	for name, v := range props {
		schema, _ := v.(map[string]any)
		if schema != nil {
			if _, mirrored := schema["x-mcp-header"]; mirrored {
				continue
			}
			if _, enum := schema["enum"]; enum {
				continue
			}
		}
		switch schemaType(schema) {
		case "string", "integer", "number":
		default:
			continue
		}
		if _, ok := args[name]; !ok {
			args[name] = stringSample(name, "")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > maxProps {
		names = names[:maxProps]
	}
	params := map[string]any{"name": t.Name, "arguments": args}
	pts := points(c, "tools/call", params, []any{"params", "arguments"}, names, source)
	desc := t.Description
	if len(desc) > 200 {
		desc = desc[:200]
	}
	for i := range pts {
		pts[i].Name = t.Name + "." + fmt.Sprint(pts[i].JSONPath[2])
		pts[i].ReadOnly = safety == ReadOnly
		pts[i].Context = []string{t.Name, t.Title, desc}
	}
	return pts
}

// PromptPoints makes a prompt's arguments injection points (prompts/get,
// which renders a template: read-only).
func PromptPoints(c *Client, p Prompt, source string) []inject.Point {
	args := map[string]any{}
	var names []string
	for _, a := range p.Arguments {
		args[a.Name] = stringSample(a.Name, "")
		names = append(names, a.Name)
	}
	if len(names) > maxProps {
		names = names[:maxProps]
	}
	pts := points(c, "prompts/get", map[string]any{"name": p.Name, "arguments": args}, []any{"params", "arguments"}, names, source)
	for i := range pts {
		pts[i].Name = p.Name + "." + fmt.Sprint(pts[i].JSONPath[2])
		pts[i].ReadOnly = true
		pts[i].Context = []string{p.Name, p.Description}
	}
	return pts
}

// points builds the request and keeps the JSON points under prefix named
// in names, each carrying the request's headers (the session, Mcp-Method,
// Mcp-Name), which inject.FromRequest would drop.
func points(c *Client, method string, params map[string]any, prefix []any, names []string, source string) []inject.Point {
	if c.Transport == SSE || len(names) == 0 {
		return nil // replies come on the stream, which injection checks can't read
	}
	body := c.Body(1, method, params)
	hdr := c.Headers(method, params)
	var out []inject.Point
	for _, p := range inject.FromRequest("POST", c.Endpoint, "application/json", string(body), nil, source) {
		if p.Location != inject.LocJSON || len(p.JSONPath) != len(prefix)+1 {
			continue
		}
		match := true
		for i, k := range prefix {
			match = match && p.JSONPath[i] == k
		}
		name, _ := p.JSONPath[len(prefix)].(string)
		if !match || !contains(names, name) {
			continue
		}
		p.Header = hdr.Clone()
		out = append(out, p)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Fingerprint is a canonical form of a tool's definition, to tell when it
// changes.
func (t Tool) Fingerprint() string {
	var v any
	if json.Unmarshal(t.Raw, &v) != nil {
		return t.Name + "\x00" + t.Description
	}
	b, _ := json.Marshal(v) // maps marshal with sorted keys
	return string(b)
}
