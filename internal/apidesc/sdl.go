package apidesc

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var (
	sdlBlockString = regexp.MustCompile(`(?s)""".*?"""`)
	sdlString      = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"`)
	sdlComment     = regexp.MustCompile(`#[^\n]*`)
	sdlDecl        = regexp.MustCompile(`\b(type|interface|union|enum|scalar|input)\s+([_A-Za-z]\w*)`)
	sdlSchemaQuery = regexp.MustCompile(`\bschema\s*(?:@\w+(?:\([^)]*\))?\s*)*\{[^}]*\bquery\s*:\s*([_A-Za-z]\w*)`)
	sdlField       = regexp.MustCompile(`([_A-Za-z]\w*)\s*(\([^)]*\))?\s*:\s*([\[\]\w!\s]+?)(?:\s*@|\s+[_A-Za-z]\w*\s*[(:]|\s*$)`)
	sdlArg         = regexp.MustCompile(`([_A-Za-z]\w*)\s*:\s*([\[\]\w!]+)`)
	sdlEnumValue   = regexp.MustCompile(`\b[_A-Za-z]\w*\b`)
	sdlDirective   = regexp.MustCompile(`@\w+(?:\([^)]*\))?`)
)

var builtinScalars = map[string]bool{"String": true, "ID": true, "Int": true, "Float": true, "Boolean": true}

// ParseSchemaFile reads a GraphQL schema from a file: an introspection
// result (JSON, with or without its "data" wrapper) or SDL.
func ParseSchemaFile(b []byte) (*Schema, error) {
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(trimmed, "{") {
		if s, err := ParseSchema(b); err == nil {
			return s, nil
		}
		var bare struct {
			Schema *Schema `json:"__schema"`
		}
		if err := json.Unmarshal(b, &bare); err == nil && bare.Schema != nil && bare.Schema.QueryType != nil {
			return bare.Schema, nil
		}
		return nil, errors.New("not an introspection result")
	}
	return ParseSDL(string(b))
}

// ParseSDL reads the parts of a schema in GraphQL SDL that requests are
// built from: the query type's fields and arguments, and each named
// type's kind.
func ParseSDL(sdl string) (*Schema, error) {
	src := sdlBlockString.ReplaceAllString(sdl, "")
	src = sdlString.ReplaceAllString(src, `""`)
	src = sdlComment.ReplaceAllString(src, "")

	kinds := map[string]string{}
	for n := range builtinScalars {
		kinds[n] = "SCALAR"
	}
	for _, m := range sdlDecl.FindAllStringSubmatch(src, -1) {
		kinds[m[2]] = map[string]string{"type": "OBJECT", "interface": "INTERFACE", "union": "UNION", "enum": "ENUM",
			"scalar": "SCALAR", "input": "INPUT_OBJECT"}[m[1]]
	}
	query := "Query"
	if m := sdlSchemaQuery.FindStringSubmatch(src); m != nil {
		query = m[1]
	}
	if kinds[query] != "OBJECT" {
		return nil, errors.New("no query type in the schema")
	}

	s := &Schema{}
	s.QueryType = &struct {
		Name string `json:"name"`
	}{query}
	for name, kind := range kinds {
		t := schemaType{Kind: kind, Name: name}
		switch {
		case name == query:
			for _, body := range typeBodies(src, "type", query) {
				t.Fields = append(t.Fields, parseFields(body, kinds)...)
			}
		case kind == "INPUT_OBJECT":
			for _, body := range typeBodies(src, "input", name) {
				for _, f := range parseFields(body, kinds) {
					t.InputFields = append(t.InputFields, struct {
						Name string   `json:"name"`
						Type *TypeRef `json:"type"`
					}{f.Name, f.Type})
				}
			}
		case kind == "ENUM":
			for _, body := range typeBodies(src, "enum", name) {
				for _, v := range sdlEnumValue.FindAllString(sdlDirective.ReplaceAllString(body, ""), -1) {
					t.EnumValues = append(t.EnumValues, struct {
						Name string `json:"name"`
					}{v})
				}
			}
		}
		s.Types = append(s.Types, t)
	}
	return s, nil
}

// schemaType is an element of Schema.Types.
type schemaType = struct {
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
	InputFields []struct {
		Name string   `json:"name"`
		Type *TypeRef `json:"type"`
	} `json:"inputFields"`
	EnumValues []struct {
		Name string `json:"name"`
	} `json:"enumValues"`
}

type schemaField = struct {
	Name string `json:"name"`
	Args []struct {
		Name string   `json:"name"`
		Type *TypeRef `json:"type"`
	} `json:"args"`
	Type *TypeRef `json:"type"`
}

// typeBodies returns the bodies (between braces) of the declaration and
// extensions of name, a keyword's (type, input, enum).
func typeBodies(src, keyword, name string) []string {
	re := regexp.MustCompile(`\b` + keyword + `\s+` + regexp.QuoteMeta(name) + `\b[^{]*\{`)
	var out []string
	for _, loc := range re.FindAllStringIndex(src, -1) {
		depth, start := 1, loc[1]
		for i := start; i < len(src); i++ {
			switch src[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					out = append(out, src[start:i])
					i = len(src)
				}
			}
		}
	}
	return out
}

func parseFields(body string, kinds map[string]string) []schemaField {
	var out []schemaField
	// One field per line keeps argument lists from running together; join
	// lines inside parentheses first.
	var b strings.Builder
	depth := 0
	for _, r := range body {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case '\n':
			if depth > 0 {
				r = ' '
			}
		}
		b.WriteRune(r)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		m := sdlField.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		f := schemaField{Name: m[1], Type: parseTypeRef(strings.TrimSpace(m[3]), kinds)}
		for _, a := range sdlArg.FindAllStringSubmatch(m[2], -1) {
			f.Args = append(f.Args, struct {
				Name string   `json:"name"`
				Type *TypeRef `json:"type"`
			}{a[1], parseTypeRef(a[2], kinds)})
		}
		out = append(out, f)
	}
	return out
}

// parseTypeRef reads a type reference: Name, Name!, [Name], [Name!]!.
func parseTypeRef(s string, kinds map[string]string) *TypeRef {
	s = strings.ReplaceAll(s, " ", "")
	if strings.HasSuffix(s, "!") {
		return &TypeRef{Kind: "NON_NULL", OfType: parseTypeRef(s[:len(s)-1], kinds)}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return &TypeRef{Kind: "LIST", OfType: parseTypeRef(s[1:len(s)-1], kinds)}
	}
	kind := kinds[s]
	if kind == "" {
		kind = "OBJECT"
	}
	return &TypeRef{Kind: kind, Name: s}
}
