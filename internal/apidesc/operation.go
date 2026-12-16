package apidesc

import (
	"net/url"
	"sort"
	"strings"
)

// Operation is one operation an OpenAPI document describes, as a request
// that can be sent (its parameters at their examples), with what the
// document says of who may call it and what it answers.
type Operation struct {
	ID           string // the operationId, or the method and path
	Method, Path string // Path is the template (/orders/{id})
	URL          *url.URL
	ContentType  string
	Body         []byte
	// Auth is the security requirement that applies to it.
	Auth Auth
	// Response is the shape of its documented success answer in JSON, or
	// nil when none is documented.
	Response *Shape
}

// Auth is an operation's security requirement.
type Auth struct {
	// Required says a caller must present credentials: a requirement is
	// listed and none of its alternatives is empty ({} allows anyone).
	Required bool
	// Schemes are the schemes it names, as the document defines them.
	Schemes []Scheme
}

// Scheme is a security scheme: Type is apiKey, http, oauth2, or
// openIdConnect; for apiKey, In (header, query, or cookie) and Name; for
// http, Scheme (bearer, basic).
type Scheme struct {
	Name, Type, In, Param, Scheme string
}

// Shape is what a JSON schema allows of a value, for telling documented
// fields from others: an object's properties, an array's items. Open says
// an object takes properties it doesn't list (additionalProperties, or
// none listed at all), so nothing in it is undocumented.
type Shape struct {
	Props map[string]*Shape
	Items *Shape
	Open  bool
}

// security returns the requirement for op: its own security, or the
// document's.
func security(r *resolver, doc, op map[string]any, v2 bool) Auth {
	req, ok := op["security"]
	if !ok {
		req = doc["security"]
	}
	list, _ := req.([]any)
	if len(list) == 0 {
		return Auth{}
	}
	defs := map[string]any{}
	if v2 {
		defs, _ = doc["securityDefinitions"].(map[string]any)
	} else if comps, ok := doc["components"].(map[string]any); ok {
		defs, _ = comps["securitySchemes"].(map[string]any)
	}
	a := Auth{Required: true}
	seen := map[string]bool{}
	for _, alt := range list {
		m, _ := alt.(map[string]any)
		if len(m) == 0 {
			a.Required = false // {}: anonymous callers allowed
			continue
		}
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			d, _ := r.deref(defs[n]).(map[string]any)
			s := Scheme{Name: n, Type: str(d["type"]), In: str(d["in"]), Param: str(d["name"]), Scheme: strings.ToLower(str(d["scheme"]))}
			if v2 && s.Type == "basic" {
				s.Type, s.Scheme = "http", "basic"
			}
			a.Schemes = append(a.Schemes, s)
		}
	}
	return a
}

// responseShape returns the shape of op's documented success answer in
// JSON: the first 2xx response (200 first) with a JSON schema.
func responseShape(doc, op map[string]any, v2 bool) *Shape {
	resps, _ := op["responses"].(map[string]any)
	codes := make([]string, 0, len(resps))
	for c := range resps {
		if strings.HasPrefix(c, "2") {
			codes = append(codes, c)
		}
	}
	sort.Strings(codes)
	r := &resolver{doc: doc} // a budget of its own
	for _, c := range codes {
		resp, _ := r.deref(resps[c]).(map[string]any)
		var schema any
		if v2 {
			schema = resp["schema"]
		} else if content, ok := resp["content"].(map[string]any); ok {
			for ct, media := range content {
				if ct == "application/json" || strings.HasSuffix(ct, "+json") {
					m, _ := media.(map[string]any)
					schema = m["schema"]
					break
				}
			}
		}
		if schema != nil {
			return r.shape(schema, 0)
		}
	}
	return nil
}

// shape builds a schema's shape, merging allOf, oneOf, and anyOf (any of
// their properties is documented).
func (r *resolver) shape(v any, depth int) *Shape {
	s, _ := r.deref(v).(map[string]any)
	if s == nil || depth > maxSchemaDepth {
		return &Shape{Open: true}
	}
	out := &Shape{Props: map[string]*Shape{}}
	for _, k := range []string{"allOf", "oneOf", "anyOf"} {
		parts, _ := s[k].([]any)
		for _, p := range parts {
			sub := r.shape(p, depth+1)
			for n, ps := range sub.Props {
				out.Props[n] = ps
			}
			if sub.Items != nil {
				out.Items = sub.Items
			}
			out.Open = out.Open || sub.Open && sub.Items == nil
		}
	}
	if items, ok := s["items"]; ok {
		out.Items = r.shape(items, depth+1)
	}
	props, _ := s["properties"].(map[string]any)
	for n, p := range props {
		out.Props[n] = r.shape(p, depth+1)
	}
	switch ap := s["additionalProperties"].(type) {
	case bool:
		out.Open = out.Open || ap
	case map[string]any:
		out.Open = true
	}
	typ := str(s["type"])
	if len(props) == 0 && out.Items == nil && len(out.Props) == 0 && (typ == "" || typ == "object") {
		out.Open = true // a free-form object, or a schema that says nothing
	}
	return out
}

// Undocumented walks a JSON value against a shape and returns the paths of
// the object keys the shape doesn't document (user.password_hash,
// items[].internal), at most limit.
func (s *Shape) Undocumented(v any, limit int) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(sh *Shape, v any, at string)
	walk = func(sh *Shape, v any, at string) {
		if sh == nil || len(out) >= limit {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if at != "" {
					p = at + "." + k
				}
				sub, ok := sh.Props[k]
				switch {
				case ok:
					walk(sub, x[k], p)
				case !sh.Open && !seen[p] && len(out) < limit:
					seen[p] = true
					out = append(out, p)
				}
			}
		case []any:
			for _, e := range x {
				walk(sh.Items, e, at+"[]")
			}
		}
	}
	walk(s, v, "")
	return out
}
