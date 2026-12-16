package apidesc

import (
	"encoding/json"
	"net/url"
	"slices"
	"testing"
)

const opsDoc = `{"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "servers": [{"url": "/api"}],
 "security": [{"bearer": []}],
 "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"},
   "key": {"type": "apiKey", "in": "query", "name": "api_key"}},
  "schemas": {"Base": {"type": "object", "properties": {"id": {"type": "integer"}}},
   "User": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"type": "object", "properties": {"name": {"type": "string"},
     "tags": {"type": "array", "items": {"type": "object", "properties": {"label": {"type": "string"}}}},
     "meta": {"type": "object", "additionalProperties": true}}}]}}},
 "paths": {
  "/public": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
  "/optional": {"get": {"security": [{}, {"bearer": []}], "responses": {"200": {"description": "ok"}}}},
  "/keyed": {"get": {"security": [{"key": []}], "responses": {"200": {"description": "ok"}}}},
  "/user": {"get": {"operationId": "getUser", "responses": {"200": {"description": "ok",
    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}}}}`

func TestOperations(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("https://api.example.org/openapi.json")
	doc, err := ParseOpenAPI(u, []byte(opsDoc))
	if err != nil || doc == nil {
		t.Fatal(err)
	}
	byPath := map[string]Operation{}
	for _, op := range doc.Ops {
		byPath[op.Path] = op
	}
	if len(byPath) != 4 {
		t.Fatalf("operations: %+v", doc.Ops)
	}
	for path, want := range map[string]bool{"/public": false, "/optional": false, "/keyed": true, "/user": true} {
		if got := byPath[path].Auth.Required; got != want {
			t.Errorf("%s required %v, want %v", path, got, want)
		}
	}
	if s := byPath["/keyed"].Auth.Schemes; len(s) != 1 || s[0].Type != "apiKey" || s[0].In != "query" || s[0].Param != "api_key" {
		t.Errorf("/keyed schemes %+v", s)
	}
	if s := byPath["/user"].Auth.Schemes; len(s) != 1 || s[0].Type != "http" || s[0].Scheme != "bearer" {
		t.Errorf("/user schemes %+v", s)
	}
	if got := byPath["/user"].URL.String(); got != "https://api.example.org/api/user" {
		t.Errorf("/user URL %s", got)
	}

	var v any
	_ = json.Unmarshal([]byte(`{"id": 1, "name": "a", "is_admin": true,
		"tags": [{"label": "x", "secret": 1}, {"label": "y", "secret": 2}], "meta": {"anything": 1}}`), &v)
	got := byPath["/user"].Response.Undocumented(v, 10)
	if !slices.Equal(got, []string{"is_admin", "tags[].secret"}) {
		t.Errorf("undocumented %v", got)
	}
	if byPath["/public"].Response != nil {
		t.Error("/public has no JSON response documented")
	}
}
