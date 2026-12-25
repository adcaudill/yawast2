package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

const valuesSpec = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{
"/api/repos/search":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}},{"name":"sort","in":"query","schema":{"type":"string"}},{"name":"since","in":"query","schema":{"type":"string"}}]}},
"/api/repos/{owner}/{repo}/issues":{
 "get":{"parameters":[{"name":"owner","in":"path","required":true,"schema":{"type":"string"}},{"name":"repo","in":"path","required":true,"schema":{"type":"string"}},{"name":"label","in":"query","schema":{"type":"string"}}]},
 "post":{"parameters":[{"name":"owner","in":"path","required":true,"schema":{"type":"string"}},{"name":"repo","in":"path","required":true,"schema":{"type":"string"}}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"title":{"type":"string"}}}}}}}},
"/api/customers":{"get":{},"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["name","country"],"properties":{"name":{"type":"string"},"country":{"type":"string"},"color":{"type":"string"},"number":{"type":"string"}}}}}}}},
"/api/orders":{"get":{}},
"/api/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"example":1001,"schema":{"type":"integer"}}]}},
"/api/customers/{id}":{
 "get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]},
 "patch":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}}}
}}`

// valuesAPI has one repository and one customer, checks what it's given,
// and says which fields it refuses. It returns the requests that changed a
// record.
func valuesAPI(t *testing.T) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var changed []string
	customers := map[string]bool{"7": true}
	next := 20 // the first made is 21, which the list names before it's there
	numbers := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var in map[string]any
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &in)
		}
		id, one := strings.CutPrefix(r.URL.Path, "/api/customers/")
		switch {
		case r.URL.Path == "/openapi.json":
			fmt.Fprint(w, valuesSpec)
		case r.URL.Path == "/api/repos/search":
			if q := r.URL.Query(); q.Get("sort") != "" || q.Has("since") && !strings.HasPrefix(q.Get("since"), "2026-") {
				w.WriteHeader(422)
				return
			}
			fmt.Fprint(w, `{"ok":true,"data":[{"id":3,"full_name":"ann/notes"}]}`)
		case r.URL.Path == "/api/orders":
			fmt.Fprint(w, `[{"id":5}]`)
		case r.URL.Path == "/api/orders/5", r.URL.Path == "/api/orders/1001":
			fmt.Fprint(w, `{"total":3}`)
		case r.URL.Path == "/api/repos/ann/notes/issues":
			fmt.Fprint(w, `[]`)
		case r.URL.Path == "/api/customers" && r.Method == "GET":
			fmt.Fprint(w, `[{"id":7,"name":"Acme","country":"DE"},{"id":21,"name":"Gone","country":"DE"}]`)
		case r.URL.Path == "/api/customers":
			if c, _ := in["country"].(string); len(c) != 2 {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"code":400,"errors":{"children":{"name":{},"country":{"errors":["This value is not valid."]},"color":{}}}}`)
				return
			}
			if in["name"] == "test" {
				w.WriteHeader(422)
				fmt.Fprint(w, `{"message":"name: This value is already used."}`)
				return
			}
			if in["color"] != nil {
				w.WriteHeader(422)
				fmt.Fprint(w, `{"detail":[{"type":"value_error","loc":["body","color"],"msg":"no","input":{"name":"test"}}]}`)
				return
			}
			if n, _ := in["number"].(string); n != "" {
				if numbers[n] {
					w.WriteHeader(400)
					fmt.Fprint(w, `{"errors":{"children":{"number":{"errors":["This number is already used."]}}}}`)
					return
				}
				numbers[n] = true
			}
			next++
			customers[fmt.Sprint(next)] = true
			fmt.Fprintf(w, `{"id":%d,"name":"test","country":"DE"}`, next)
		case one && customers[id]:
			if r.Method != "GET" {
				changed = append(changed, id)
			}
			fmt.Fprintf(w, `{"id":%s}`, id)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"message":"not found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(changed) }
}

// pointsAfter publishes the document's page and records the injection points.
type pointsAfter struct{ got *[]inject.Point }

func (pointsAfter) Meta() engine.Meta {
	return engine.Meta{ID: "test.points", Name: "points", Phase: engine.PhaseActive}
}

func (c pointsAfter) Run(_ context.Context, env *engine.Env) error {
	*c.got = facts.InjectionPoints(env)
	return nil
}

func apiPoints(t *testing.T, level engine.Intrusiveness) ([]inject.Point, []string) {
	t.Helper()
	base, changed := valuesAPI(t)
	var pts []inject.Point
	enginetest.RunWith(t, base+"/", level, engine.Settings{APIDocs: []engine.APIDoc{{Source: "spec", Body: []byte(valuesSpec)}}},
		OpenAPI{}, APIValues{}, pointsAfter{&pts})
	return pts, changed()
}

func find(t *testing.T, pts []inject.Point, method string, loc inject.Location, name, inPath string) inject.Point {
	t.Helper()
	for _, p := range pts {
		if p.Method == method && p.Location == loc && p.Name == name && strings.Contains(p.URL.Path, inPath) {
			return p
		}
	}
	t.Fatalf("no point %s %s %s in %s", method, loc, name, inPath)
	return inject.Point{}
}

// TestAPIValues: the points of an API's operations name records that are
// there, and hold what the API takes.
func TestAPIValues(t *testing.T) {
	t.Parallel()
	pts, changed := apiPoints(t, engine.Intrusive)
	// Two parameters from one name, a list's envelope opened.
	for _, m := range []string{"GET", "POST"} {
		loc, name := inject.LocQuery, "label"
		if m == "POST" {
			loc, name = inject.LocJSON, "title"
		}
		if p := find(t, pts, m, loc, name, "/issues"); p.URL.Path != "/api/repos/ann/notes/issues" {
			t.Errorf("%s issues at %s", m, p.URL)
		}
	}
	if p := find(t, pts, "GET", inject.LocPath, "repo", "/issues"); p.Value != "notes" {
		t.Errorf("repo is %q", p.Value)
	}
	// The document's own example, which works, stays.
	if p := find(t, pts, "GET", inject.LocPath, "id", "/orders/"); p.Value != "1001" {
		t.Errorf("order %q, want the documented 1001", p.Value)
	}
	// Query parameters refused together: each alone.
	if p := find(t, pts, "GET", inject.LocQuery, "q", "/search"); p.URL.Query().Has("sort") {
		t.Errorf("q still sent with sort: %s", p.URL)
	}
	if p := find(t, pts, "GET", inject.LocQuery, "since", "/search"); !strings.HasPrefix(p.Value, "2026-") {
		t.Errorf("since is %q, want a date", p.Value)
	}
	// The refused fields: one from a listed record, one left out.
	p := find(t, pts, "POST", inject.LocJSON, "name", "/customers")
	if d := decodeObject(p.JSON); d["country"] != "DE" || d["color"] != nil || d["number"] != nil { // the number is taken by the second time
		t.Errorf("body %s", p.JSON)
	}
	if p := find(t, pts, "POST", inject.LocJSON, "color", "/customers"); decodeObject(p.JSON)["color"] == nil {
		t.Errorf("color's own point lacks it: %s", p.JSON)
	}
	// A record is read as it is, and changed only if the scan made it.
	if p := find(t, pts, "GET", inject.LocPath, "id", "/customers/"); p.Value != "7" {
		t.Errorf("customer %q", p.Value)
	}
	if p := find(t, pts, "PATCH", inject.LocJSON, "name", "/customers/"); p.URL.Path == "/api/customers/7" || strings.HasSuffix(p.URL.Path, "/test") {
		t.Errorf("PATCH goes to %s", p.URL.Path)
	}
	if slices.Contains(changed, "7") {
		t.Error("changed a record the scan didn't make")
	}
}

// TestAPIValuesSafe: at the safe level nothing is sent that writes.
func TestAPIValuesSafe(t *testing.T) {
	t.Parallel()
	pts, changed := apiPoints(t, engine.Safe)
	if p := find(t, pts, "PATCH", inject.LocJSON, "name", "/customers/"); p.URL.Path == "/api/customers/7" {
		t.Errorf("PATCH goes to %s", p.URL.Path)
	}
	if len(changed) > 0 {
		t.Errorf("changed %v", changed)
	}
}

// TestRefusedFields: the fields an error names, in the shapes APIs use.
func TestRefusedFields(t *testing.T) {
	t.Parallel()
	doc := map[string]any{"name": "test", "country": "test", "currency": "test"}
	for body, want := range map[string][]string{
		`{"errors":{"children":{"name":{},"country":{"errors":["not valid"]}}}}`:                     {"country"},
		`{"detail":[{"loc":["body","currency"],"msg":"bad","input":{"name":"x","country":"test"}}]}`: {"currency"},
		// Symfony's, with a field that holds others and nothing wrong.
		`{"errors":{"children":{"name":{"children":[{"children":{}}]},"currency":{"errors":["no"]}}}}`: {"currency"},
		`{"message":"[Name]: Required"}`: {"name"},
		`{"message":"Bad request"}`:      {},
		`not JSON`:                       nil,
	} {
		if got := refused([]byte(body), doc); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
}
