package discovery

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestFieldErrors: the place of each field an answer finds fault with, as
// FastAPI, Laravel, and ASP.NET give it.
func TestFieldErrors(t *testing.T) {
	t.Parallel()
	for body, want := range map[string][]fieldError{
		`{"detail":[{"type":"uuid_parsing","loc":["body","food","id"],"msg":"Input should be a valid UUID","input":"test"}]}`: {{path: []any{"food", "id"}, uuid: true}},
		`{"detail":[{"type":"missing","loc":["body","items",0,"listId"],"msg":"Field required"}]}`:                            {{path: []any{"items", 0, "listId"}, missing: true}},
		`{"errors":{"items.0.name":["The name is too long."]}}`:                                                               {{path: []any{"items", 0, "name"}}},
		`{"errors":{"$.items[2].id":["The JSON value could not be converted to System.Guid."]}}`:                              {{path: []any{"items", 2, "id"}, uuid: true}},
		`{"detail":[{"type":"missing","loc":["query","page"],"msg":"Field required"}]}`:                                       nil,
		`{"message":"Bad request"}`: nil,
		`not JSON`:                  nil,
	} {
		if got := fieldErrors([]byte(body)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", body, got, want)
		}
	}
}

// TestLocate: a path that names a union's type leads to the field.
func TestLocate(t *testing.T) {
	t.Parallel()
	doc := decodeObject([]byte(`{"food":{"id":"x"},"items":[{"id":"y"}],"name":"n"}`))
	for _, c := range []struct {
		path []any
		want string
	}{
		{[]any{"food", "IngredientFood", "id"}, "[food id]"},
		{[]any{"items", 0, "id"}, "[items 0 id]"},
		{[]any{"items", 3, "id"}, ""},
		{[]any{"name", "str"}, "[name]"},
		{[]any{"listId"}, "[listId]"},
	} {
		got := ""
		if p, ok := locate(doc, c.path); ok {
			got = fmt.Sprint(p.path)
		}
		if got != c.want {
			t.Errorf("%v: %q, want %q", c.path, got, c.want)
		}
	}
}

const strictSpec = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{
"/api/items":{"get":{},
 "post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"note":{"type":"string"},"labelId":{"type":"string"},"shoppingListId":{"type":"string"},"label":{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"}}}}}}}}},
 "put":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string"}}}}}}}},
"/api/labels":{"get":{},"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}}},
"/api/shopping/lists":{"get":{}},
"/api/pages":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"title":{"type":"string"}}}}}}}},
"/api/pages/{slug}":{
 "get":{"parameters":[{"name":"slug","in":"path","required":true,"schema":{"type":"string"}}]},
 "put":{"parameters":[{"name":"slug","in":"path","required":true,"schema":{"type":"string"}}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"title":{"type":"string"}}}}}}}}
}}`

const (
	labelUUID = "11111111-2222-4333-8444-555555555555"
	listUUID  = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	itemUUID  = "99999999-8888-4777-8666-555555555555" // someone else's
	pageUUID  = "12121212-3434-4565-8787-909090909090"
)

// TestStrictBodies: an API that takes only UUIDs of records there are, and
// says where in the body one is wrong, gets bodies it accepts; a slug alone
// names the record a POST made; and a PUT never names one the scan didn't.
func TestStrictBodies(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	labels, puts := false, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := io.ReadAll(r.Body)
		in := decodeObject(b)
		var bad []map[string]any
		wrong := func(typ, msg string, loc ...any) {
			bad = append(bad, map[string]any{"type": typ, "msg": msg, "loc": append([]any{"body"}, loc...)})
		}
		id := func(m map[string]any, k string, required bool, loc ...any) {
			x, there := m[k]
			s, _ := x.(string)
			switch {
			case !there && required:
				wrong("missing", "Field required", loc...)
			case there && !anUUID.MatchString(s):
				wrong("uuid_parsing", "Input should be a valid UUID", loc...)
			}
		}
		refuse := func() bool {
			if len(bad) == 0 {
				return false
			}
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(map[string]any{"detail": bad})
			return true
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/items":
			fmt.Fprintf(w, `{"items":[{"id":%q,"note":"theirs"}]}`, itemUUID)
		case "POST /api/items":
			id(in, "labelId", false, "labelId")
			id(in, "shoppingListId", true, "shoppingListId")
			label, _ := in["label"].(map[string]any)
			if label != nil {
				id(label, "id", true, "label", "Label", "id")
			}
			if refuse() {
				return
			}
			if in["shoppingListId"] != listUUID || label != nil && (!labels || label["id"] != labelUUID) {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(201)
			fmt.Fprint(w, `{}`)
		case "PUT /api/items":
			puts = append(puts, fmt.Sprint(in["id"]))
			if id(in, "id", true, "id"); !refuse() {
				fmt.Fprint(w, `{}`)
			}
		case "GET /api/labels":
			if labels {
				fmt.Fprintf(w, `[{"id":%q,"name":"test"}]`, labelUUID)
			} else {
				fmt.Fprint(w, `[]`)
			}
		case "POST /api/labels":
			labels = true
			fmt.Fprintf(w, `{"id":%q,"name":"test"}`, labelUUID)
		case "GET /api/shopping/lists":
			fmt.Fprintf(w, `{"items":[{"id":%q,"name":"Weekly"}]}`, listUUID)
		case "POST /api/pages":
			w.WriteHeader(201)
			fmt.Fprint(w, `"my-page"`)
		case "GET /api/pages/my-page":
			fmt.Fprintf(w, `{"id":%q,"slug":"my-page","title":"test"}`, pageUUID)
		case "PUT /api/pages/my-page":
			if id(in, "id", true, "id"); !refuse() {
				puts = append(puts, "page "+fmt.Sprint(in["id"]))
				fmt.Fprint(w, `{}`)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	var pts []inject.Point
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{APIDocs: []engine.APIDoc{{Source: "spec", Body: []byte(strictSpec)}}},
		OpenAPI{}, APIValues{}, pointsAfter{&pts})
	d := decodeObject(find(t, pts, "POST", inject.LocJSON, "note", "/items").JSON)
	label, _ := d["label"].(map[string]any)
	if d["shoppingListId"] != listUUID || label["id"] != labelUUID {
		t.Errorf("item: %v", d)
	}
	if p := find(t, pts, "PUT", inject.LocJSON, "title", "/pages/"); !strings.HasSuffix(p.URL.Path, "/my-page") || decodeObject(p.JSON)["id"] != pageUUID {
		t.Errorf("page: %s %s", p.URL.Path, p.JSON)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range puts {
		if p == itemUUID {
			t.Error("a PUT names a record the scan didn't make")
		}
	}
	if len(puts) == 0 {
		t.Error("no PUT was tried")
	}
}

const bulkSpec = `{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{
"/api/shopping/lists":{"get":{"responses":{"200":{"description":"ok"}}}},
"/api/items/bulk":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"array","items":{"type":"object",
"properties":{"note":{"type":"string"},"shoppingListId":{"type":"string"}}}}}}},"responses":{"201":{"description":"ok"}}}}}}`

// TestListBodies: the records of a body that is a list are corrected as a
// body of one is, and sent in their list; an error with no field is let be.
func TestListBodies(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/shopping/lists":
			fmt.Fprintf(w, `{"items":[{"id":%q,"name":"Weekly"}]}`, listUUID)
		case "POST /api/items/bulk":
			var l []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&l)
			if len(l) == 1 && l[0]["shoppingListId"] == listUUID {
				w.WriteHeader(201)
				fmt.Fprint(w, `[]`)
				return
			}
			w.WriteHeader(422)
			fmt.Fprint(w, `{"detail":[{"type":"value_error","msg":"Invalid","loc":["body"]},`+
				`{"type":"uuid_parsing","msg":"Input should be a valid UUID","loc":["body",0,"shoppingListId"]}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	var pts []inject.Point
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{APIDocs: []engine.APIDoc{{Source: "spec", Body: []byte(bulkSpec)}}},
		OpenAPI{}, APIValues{}, pointsAfter{&pts})
	for _, p := range pts {
		if p.Location != inject.LocJSON {
			continue
		}
		var l []map[string]any
		if err := json.Unmarshal(p.JSON, &l); err != nil || len(l) != 1 || l[0]["shoppingListId"] != listUUID || len(p.JSONPath) != 2 {
			t.Errorf("%s: %s %v", p.Name, p.JSON, p.JSONPath)
		}
		return
	}
	t.Errorf("no point of the list: %+v", pts)
}
