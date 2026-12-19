package apidesc

import (
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/inject"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func describe(pts []inject.Point) []string {
	var out []string
	for _, p := range pts {
		u := *p.URL
		u.RawQuery = ""
		out = append(out, p.Method+" "+u.String()+" "+string(p.Location)+" "+p.Name+"="+p.Value)
	}
	sort.Strings(out)
	return out
}

func TestSwagger2YAML(t *testing.T) {
	doc := `swagger: 2.0
info: {title: Pets}
host: api.example.com
basePath: /v1
schemes: [https]
paths:
  /pets:
    get:
      parameters:
        - {name: tag, in: query, type: string, enum: [dog, cat]}
        - {name: X-Trace, in: header, type: string}
    post:
      parameters:
        - name: body
          in: body
          schema: {$ref: "#/definitions/Pet"}
  /pets/{id}/notes:
    post:
      parameters:
        - {name: id, in: path, type: integer}
        - {name: note, in: formData, type: string}
    put:
      parameters:
        - {name: id, in: path, type: integer}
    delete:
      operationId: deleteNotes
      summary: Delete the notes
      parameters:
        - {name: id, in: path, type: integer}
    head:
      parameters:
        - {name: id, in: path, type: integer}
definitions:
  Pet:
    allOf:
      - {$ref: "#/definitions/Named"}
      - properties: {age: {type: integer}}
  Named:
    properties: {name: {type: string, example: Rex}}
`
	got, err := ParseOpenAPI(mustURL(t, "https://api.example.com/docs/swagger.yaml"), []byte(doc))
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	if got.Version != "2.0" || got.Title != "Pets" || got.Base.String() != "https://api.example.com/v1" ||
		got.Operations != 6 || got.Tested != 5 || got.Skipped["HEAD operations"] != 1 {
		t.Errorf("summary: %+v", got)
	}
	want := []string{
		"DELETE https://api.example.com/v1/pets/1/notes path id=1",
		"GET https://api.example.com/v1/pets query tag=dog",
		"POST https://api.example.com/v1/pets body-json age=1",
		"POST https://api.example.com/v1/pets body-json name=Rex",
		"POST https://api.example.com/v1/pets/1/notes body-form note=test",
		"POST https://api.example.com/v1/pets/1/notes path id=1",
		"PUT https://api.example.com/v1/pets/1/notes path id=1",
	}
	if d := describe(got.Points); strings.Join(d, "\n") != strings.Join(want, "\n") {
		t.Errorf("points:\n%s", strings.Join(d, "\n"))
	}
	// The operation's ID and summary describe it, for the safety filter.
	for _, p := range got.Points {
		switch p.Method {
		case "DELETE":
			if strings.Join(p.Context, "|") != "deleteNotes|Delete the notes" || !p.Hazard().Found() {
				t.Errorf("context: %q, hazard %v", p.Context, p.Hazard())
			}
		case "PUT":
			if h := p.Hazard(); h.Found() {
				t.Errorf("PUT held: %v", h)
			}
		}
	}
}

func TestOpenAPI3Servers(t *testing.T) {
	doc := `{"openapi": "3.1.0", "info": {"title": "T"},
  "servers": [{"url": "https://{env}.petstore.io/{base}", "variables": {"env": {"default": "api"}, "base": {"default": "v2"}}}],
  "paths": {"/items": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": ["string", "null"]}}]}}}}`
	got, err := ParseOpenAPI(mustURL(t, "https://api.petstore.io/openapi.json"), []byte(doc))
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	if d := describe(got.Points); len(d) != 1 || d[0] != "GET https://api.petstore.io/v2/items query q=test" {
		t.Errorf("points: %v", d)
	}

	// A server on another host is another target: nothing is tested.
	got, _ = ParseOpenAPI(mustURL(t, "https://www.petstore.io/openapi.json"), []byte(doc))
	if got == nil || len(got.Points) != 0 || got.Skipped["server on another host (api.petstore.io)"] != 1 {
		t.Errorf("other host: %+v", got)
	}
}

func TestNotOpenAPI(t *testing.T) {
	for _, body := range []string{"<html>openapi: 3</html>", `{"openapi": "3.0.0"}`, `{"swagger": "1.2", "paths": {}}`, "x: [", ""} {
		if got, err := ParseOpenAPI(mustURL(t, "https://example.com/x"), []byte(body)); got != nil || err != nil {
			t.Errorf("%q: %+v %v", body, got, err)
		}
	}
}

const schema = `{"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [
 {"kind": "OBJECT", "name": "Query", "fields": [
   {"name": "user", "args": [{"name": "login", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}},
                             {"name": "limit", "type": {"kind": "SCALAR", "name": "Int"}}],
    "type": {"kind": "OBJECT", "name": "User"}},
   {"name": "count", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}, {"name": "n", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}}],
    "type": {"kind": "SCALAR", "name": "Int"}},
   {"name": "search", "args": [{"name": "filter", "type": {"kind": "NON_NULL", "ofType": {"kind": "INPUT_OBJECT", "name": "Filter"}}}, {"name": "q", "type": {"kind": "SCALAR", "name": "String"}}],
    "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}},
   {"name": "tags", "args": [{"name": "names", "type": {"kind": "LIST", "ofType": {"kind": "SCALAR", "name": "String"}}}],
    "type": {"kind": "SCALAR", "name": "String"}},
   {"name": "me", "args": [], "type": {"kind": "OBJECT", "name": "User"}}]},
 {"kind": "OBJECT", "name": "Mutation", "fields": [{"name": "deleteUser", "args": [{"name": "login", "type": {"kind": "SCALAR", "name": "String"}}], "type": {"kind": "SCALAR", "name": "Boolean"}}]},
 {"kind": "OBJECT", "name": "User", "fields": [{"name": "login", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]}]}}}`

func TestGraphQLPoints(t *testing.T) {
	s, err := ParseSchema([]byte(schema))
	if err != nil {
		t.Fatal(err)
	}
	pts := GraphQLPoints(mustURL(t, "https://example.com/graphql"), s)
	var names []string
	for _, p := range pts {
		names = append(names, p.Name)
		if !p.ReadOnly || !p.Idempotent() || p.Method != "POST" || p.Location != inject.LocJSON {
			t.Errorf("%s: %+v", p.Name, p)
		}
	}
	// search needs an input object the schema doesn't define; tags' list
	// gets one element; me has no arguments; mutations are never tested.
	if strings.Join(names, " ") != "user.login count.id tags.names.0" {
		t.Errorf("points: %v", names)
	}
	if q := string(pts[0].JSON); !strings.Contains(q, `query Yawast($login: String!) { user(login: $login) { __typename } }`) {
		t.Errorf("user query: %s", q)
	}
	if q := string(pts[1].JSON); !strings.Contains(q, `count(id: $id, n: $n) }`) || !strings.Contains(q, `"n":1`) {
		t.Errorf("count query: %s", q)
	}
}

// TestOpenAPIEscapedSlashes: PHP's json_encode escapes every slash, which
// JSON allows and YAML parsers reject.
func TestOpenAPIEscapedSlashes(t *testing.T) {
	doc := `{"openapi":"3.0.3","info":{"title":"PHP","version":"1"},"servers":[{"url":"\/php"}],` +
		`"paths":{"\/items":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string","example":"x"}}]}}}}`
	got, err := ParseOpenAPI(mustURL(t, "https://api.example.com/php/openapi.json"), []byte(doc))
	if err != nil || got == nil || len(got.Points) != 1 || got.Points[0].URL.Path != "/php/items" {
		t.Fatalf("%+v %v", got, err)
	}
}

// TestOpenAPIPlaceholderServer: a document naming a host that can't be a
// real site (DVWA's servers: http://dvwa.test) was written for wherever
// it's served from, so its operations are tested there.
func TestOpenAPIPlaceholderServer(t *testing.T) {
	doc := `{"openapi": "3.0.0", "servers": [{"url": "http://dvwa.test"}],
  "paths": {"/vulnerabilities/api/v2/health/connectivity": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"target": {"type": "string"}}}}}}}}}}`
	got, err := ParseOpenAPI(mustURL(t, "http://127.0.0.1:8673/vulnerabilities/api/openapi.yml"), []byte(doc))
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	if got.Placeholder != "dvwa.test" || got.Base.Host != "127.0.0.1:8673" || len(got.Points) == 0 {
		t.Errorf("placeholder: %q base %v points %v", got.Placeholder, got.Base, describe(got.Points))
	}
	for host, want := range map[string]bool{"dvwa.test": true, "api.example.com": true, "localhost:8080": true,
		"x.invalid": true, "{host}": true, "api.github.com": false, "petstore.swagger.io": false} {
		if placeholderHost(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
}

// TestGraphQLInputObjects: an input object argument (SkyWalking's
// queryLogs(condition: LogQueryCondition)) gives a point for each of its
// String fields, each in a request of its own: the required fields filled
// in (an enum's first value, a nested input object's required Int), the
// other optional ones left out.
func TestGraphQLInputObjects(t *testing.T) {
	const doc = `{"data": {"__schema": {"queryType": {"name": "Query"}, "types": [
 {"kind": "OBJECT", "name": "Query", "fields": [
   {"name": "queryLogs", "args": [{"name": "condition", "type": {"kind": "INPUT_OBJECT", "name": "LogQueryCondition"}}],
    "type": {"kind": "OBJECT", "name": "Logs"}}]},
 {"kind": "INPUT_OBJECT", "name": "LogQueryCondition", "inputFields": [
   {"name": "metricName", "type": {"kind": "SCALAR", "name": "String"}},
   {"name": "serviceId", "type": {"kind": "SCALAR", "name": "ID"}},
   {"name": "state", "type": {"kind": "NON_NULL", "ofType": {"kind": "ENUM", "name": "LogState"}}},
   {"name": "paging", "type": {"kind": "NON_NULL", "ofType": {"kind": "INPUT_OBJECT", "name": "Pagination"}}}]},
 {"kind": "INPUT_OBJECT", "name": "Pagination", "inputFields": [
   {"name": "pageNum", "type": {"kind": "SCALAR", "name": "Int"}},
   {"name": "pageSize", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}}]},
 {"kind": "ENUM", "name": "LogState", "enumValues": [{"name": "ALL"}, {"name": "ERROR"}]},
 {"kind": "OBJECT", "name": "Logs", "fields": [{"name": "total", "args": [], "type": {"kind": "SCALAR", "name": "Int"}}]}]}}}`
	s, err := ParseSchema([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	pts := GraphQLPoints(mustURL(t, "https://example.com/graphql"), s)
	if len(pts) != 2 || pts[0].Name != "queryLogs.condition.metricName" || pts[1].Name != "queryLogs.condition.serviceId" {
		t.Fatalf("points: %v", describe(pts))
	}
	q := string(pts[0].JSON)
	for _, want := range []string{`query Yawast($condition: LogQueryCondition) { queryLogs(condition: $condition) { __typename } }`,
		`"metricName":"test"`, `"state":"ALL"`, `"paging":{"pageSize":1}`} {
		if !strings.Contains(q, want) {
			t.Errorf("metricName's request lacks %s: %s", want, q)
		}
	}
	if strings.Contains(q, "serviceId") || !strings.Contains(string(pts[1].JSON), `"serviceId":"1"`) || strings.Contains(string(pts[1].JSON), "metricName") {
		t.Errorf("each target in its own request: %s / %s", q, pts[1].JSON)
	}
}
