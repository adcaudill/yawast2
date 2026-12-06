package apidesc

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/inject"
)

// maxGraphQLFields bounds the query fields turned into requests.
const maxGraphQLFields = 50

// SchemaQuery asks for what building requests needs: the root types, and
// every type's fields with their arguments and type references.
const SchemaQuery = `query IntrospectionSchema { __schema { queryType { name } mutationType { name } ` +
	`types { kind name fields { name args { name type { ...Ref } } type { ...Ref } } } } } ` +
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
			Name string `json:"name"`
			Args []struct {
				Name string   `json:"name"`
				Type *TypeRef `json:"type"`
			} `json:"args"`
			Type *TypeRef `json:"type"`
		} `json:"fields"`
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

// GraphQLPoints returns injection points for the query fields of schema at
// endpoint: one per String or ID argument, sent as a variable of a query
// that selects only the field (and its __typename), as a JSON POST. The
// points are read-only: queries do not change data, so they are tested at
// the safe level. Mutations and subscriptions are left out. Fields with a
// required argument of another type (an input object, an enum, a list) are
// skipped, as there is no value to send.
func GraphQLPoints(endpoint *url.URL, s *Schema) []inject.Point {
	kinds := map[string]string{}
	for _, t := range s.Types {
		kinds[t.Name] = t.Kind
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
			var decls, args, targets []string
			vars := map[string]any{}
			ok := true
			for _, a := range f.Args {
				n := a.Type.named()
				sample, known := sampleValues[n.Name]
				plain := a.Type.Kind == "SCALAR" || (a.Type.Kind == "NON_NULL" && a.Type.OfType != nil && a.Type.OfType.Kind == "SCALAR")
				if !known || !plain {
					if a.Type.Kind == "NON_NULL" {
						ok = false // required, and no value to send
					}
					continue // optional: left out
				}
				target := n.Name == "String" || n.Name == "ID"
				if !target && a.Type.Kind != "NON_NULL" {
					continue // optional, and not tested: left out
				}
				decls = append(decls, "$"+a.Name+": "+a.Type.String())
				args = append(args, a.Name+": $"+a.Name)
				vars[a.Name] = sample
				if target {
					targets = append(targets, a.Name)
				}
			}
			if !ok || len(targets) == 0 {
				continue
			}
			fields++
			selection := ""
			if k := kinds[f.Type.named().Name]; k == "OBJECT" || k == "INTERFACE" || k == "UNION" {
				selection = " { __typename }"
			}
			query := "query Yawast(" + strings.Join(decls, ", ") + ") { " + f.Name + "(" + strings.Join(args, ", ") + ")" + selection + " }"
			body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
			for _, p := range inject.FromRequest("POST", endpoint, "application/json", string(body), nil, "graphql@"+endpoint.String()) {
				if p.Location != inject.LocJSON || len(p.JSONPath) != 2 || p.JSONPath[0] != "variables" {
					continue
				}
				arg, _ := p.JSONPath[1].(string)
				if !slices.Contains(targets, arg) {
					continue
				}
				p.Name = f.Name + "." + arg
				p.ReadOnly = true
				p.Context = []string{f.Name}
				out = append(out, p)
			}
		}
	}
	return out
}
