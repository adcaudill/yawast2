package apidesc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/inject"
)

// maxGraphQLFields bounds the query fields turned into requests.
const maxGraphQLFields = 50

// SchemaQuery asks for what building requests needs: the root types, and
// every type's fields with their arguments and type references, input
// objects' fields, and enums' values.
const SchemaQuery = `query IntrospectionSchema { __schema { queryType { name } mutationType { name } ` +
	`types { kind name fields { name args { name type { ...Ref } } type { ...Ref } } ` +
	`inputFields { name type { ...Ref } } enumValues { name } } } } ` +
	`fragment Ref on __Type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }`

// TypeRef is a GraphQL type reference from introspection.
type TypeRef struct {
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	OfType *TypeRef `json:"ofType"`
}

// named returns the named type under any NON_NULL and LIST wrappers.
func (t *TypeRef) named() *TypeRef {
	for t != nil && t.OfType != nil && (t.Kind == "NON_NULL" || t.Kind == "LIST") {
		t = t.OfType
	}
	return t
}

// String renders the reference in GraphQL syntax: String!, [ID!].
func (t *TypeRef) String() string {
	switch {
	case t == nil:
		return ""
	case t.Kind == "NON_NULL":
		return t.OfType.String() + "!"
	case t.Kind == "LIST":
		return "[" + t.OfType.String() + "]"
	}
	return t.Name
}

// Schema is the part of an introspection result requests are built from.
type Schema struct {
	QueryType *struct {
		Name string `json:"name"`
	} `json:"queryType"`
	Types []struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		Fields []struct {
			Name string     `json:"name"`
			Args []argument `json:"args"`
			Type *TypeRef   `json:"type"`
		} `json:"fields"`
		InputFields []struct {
			Name string   `json:"name"`
			Type *TypeRef `json:"type"`
		} `json:"inputFields"`
		EnumValues []struct {
			Name string `json:"name"`
		} `json:"enumValues"`
	} `json:"types"`
}

// ParseSchema reads an introspection response.
func ParseSchema(body []byte) (*Schema, error) {
	var resp struct {
		Data *struct {
			Schema *Schema `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil || resp.Data.Schema == nil || resp.Data.Schema.QueryType == nil {
		return nil, errors.New("no schema in the response")
	}
	return resp.Data.Schema, nil
}

// sampleValues are the values sent for scalar arguments.
var sampleValues = map[string]any{"String": "test", "ID": "1", "Int": 1, "Float": 1.5, "Boolean": true}

// maxInputDepth bounds how deep input objects are filled in.
const maxInputDepth = 4

// maxFieldTargets bounds the points one query field gives.
const maxFieldTargets = 10

type inputField struct {
	name string
	typ  *TypeRef
}

type argument = struct {
	Name string   `json:"name"`
	Type *TypeRef `json:"type"`
}

// values builds arguments' values from a schema: samples for scalars, an
// enum's first value, and input objects with their required fields. With
// only empty, every optional String or ID field is filled in too and
// recorded (the targets, by their path under variables); with only set,
// just that one: other optional fields are left out, as a client leaves
// them (a String a server reads as a number fails the whole query).
type values struct {
	kinds   map[string]string
	inputs  map[string][]inputField
	enums   map[string]string
	targets []string // JSON paths under variables, joined with "."
	only    string
}

func isText(t *TypeRef) bool {
	n := t.named()
	return n != nil && n.Kind == "SCALAR" && (n.Name == "String" || n.Name == "ID")
}

// of returns a value for a reference of type t at path, and whether one
// could be made. Strings and IDs are recorded as targets.
func (v *values) of(t *TypeRef, path []string, depth int) (any, bool) {
	switch {
	case t == nil:
		return nil, false
	case t.Kind == "NON_NULL":
		return v.of(t.OfType, path, depth)
	case t.Kind == "LIST":
		// One element, its path under the list's index.
		if el, ok := v.of(t.OfType, append(append([]string(nil), path...), "0"), depth); ok {
			return []any{el}, true
		}
		return []any{}, true
	}
	kind := t.Kind
	if kind == "" {
		kind = v.kinds[t.Name]
	}
	switch kind {
	case "SCALAR":
		sample, ok := sampleValues[t.Name]
		if ok && isText(t) && len(v.targets) < maxFieldTargets {
			v.targets = append(v.targets, strings.Join(path, "."))
		}
		return sample, ok
	case "ENUM":
		e, ok := v.enums[t.Name]
		return e, ok
	case "INPUT_OBJECT":
		// One the schema doesn't define: its required fields are unknown.
		if depth >= maxInputDepth || v.kinds[t.Name] != "INPUT_OBJECT" {
			return nil, false
		}
		obj := map[string]any{}
		for _, f := range v.inputs[t.Name] {
			fp := append(append([]string(nil), path...), f.name)
			required := f.typ.Kind == "NON_NULL"
			if !required && (!isText(f.typ) || (v.only != "" && strings.Join(fp, ".") != v.only)) {
				continue // optional, and not tested: left out
			}
			val, ok := v.of(f.typ, fp, depth+1)
			if !ok {
				if required {
					return nil, false
				}
				continue
			}
			obj[f.name] = val
		}
		return obj, true
	}
	return nil, false
}

// GraphQLPoints returns injection points for the query fields of schema at
// endpoint: one per String or ID argument, or String or ID field of an
// input object argument (its required fields filled in: samples, enums'
// first values), each sent as a variable of its own query that selects only
// the field (and its __typename), as a JSON POST, with no other optional
// value. The points are read-only: queries do not change data, so they are
// tested at the safe level. Mutations and subscriptions are left out.
// Fields with a required argument there is no value for (a custom scalar)
// are skipped.
func GraphQLPoints(endpoint *url.URL, s *Schema) []inject.Point {
	v := &values{kinds: map[string]string{}, inputs: map[string][]inputField{}, enums: map[string]string{}}
	for _, t := range s.Types {
		v.kinds[t.Name] = t.Kind
		for _, f := range t.InputFields {
			v.inputs[t.Name] = append(v.inputs[t.Name], inputField{f.Name, f.Type})
		}
		if len(t.EnumValues) > 0 {
			v.enums[t.Name] = t.EnumValues[0].Name
		}
	}
	var out []inject.Point
	fields := 0
	for _, t := range s.Types {
		if t.Name != s.QueryType.Name {
			continue
		}
		for _, f := range t.Fields {
			if fields >= maxGraphQLFields || strings.HasPrefix(f.Name, "__") {
				continue
			}
			// The targets: every String or ID, every optional one in.
			v.targets, v.only = nil, ""
			ok := true
			for _, a := range f.Args {
				if _, made := v.of(a.Type, []string{a.Name}, 0); !made && a.Type.Kind == "NON_NULL" {
					ok = false // required, and no value to send
				}
			}
			targets := v.targets
			if !ok || len(targets) == 0 {
				continue
			}
			fields++
			selection := ""
			if k := v.kinds[f.Type.named().Name]; k == "OBJECT" || k == "INTERFACE" || k == "UNION" {
				selection = " { __typename }"
			}
			for _, target := range targets {
				out = append(out, v.point(endpoint, f.Name, f.Args, selection, target)...)
			}
		}
	}
	return out
}

// point builds field's query with target as the only optional String or
// ID value, and returns target's injection point.
func (v *values) point(endpoint *url.URL, field string, fargs []argument, selection, target string) []inject.Point {
	var decls, args []string
	vars := map[string]any{}
	v.only = target
	defer func() { v.only, v.targets = "", nil }()
	for _, a := range fargs {
		val, made := v.of(a.Type, []string{a.Name}, 0)
		mine := target == a.Name || strings.HasPrefix(target, a.Name+".")
		if !made || (a.Type.Kind != "NON_NULL" && !mine) {
			continue // optional, and not this target's: left out
		}
		decls = append(decls, "$"+a.Name+": "+a.Type.String())
		args = append(args, a.Name+": $"+a.Name)
		vars[a.Name] = val
	}
	query := "query Yawast(" + strings.Join(decls, ", ") + ") { " + field + "(" + strings.Join(args, ", ") + ")" + selection + " }"
	body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	var out []inject.Point
	for _, p := range inject.FromRequest("POST", endpoint, "application/json", string(body), nil, "graphql@"+endpoint.String()) {
		if p.Location != inject.LocJSON || len(p.JSONPath) < 2 || p.JSONPath[0] != "variables" {
			continue
		}
		var parts []string
		for _, el := range p.JSONPath[1:] {
			parts = append(parts, fmt.Sprint(el))
		}
		if strings.Join(parts, ".") != target {
			continue
		}
		p.Name = field + "." + target
		p.ReadOnly = true
		p.Context = []string{field}
		out = append(out, p)
	}
	return out
}
