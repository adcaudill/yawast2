package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func graphQLQuery(r *http.Request) string {
	if r.Method == http.MethodGet {
		return r.URL.Query().Get("query")
	}
	var body struct{ Query string }
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &body)
	return body.Query
}

const schemaResponse = `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
"types":[{"name":"Query"},{"name":"Mutation"},{"name":"User"},{"name":"__Schema"},{"name":"String"}]}}}`

func TestGraphQL(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>home</html>") })
	// Introspection enabled, over POST.
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.Contains(graphQLQuery(r), "__schema") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, schemaResponse)
	})
	// Introspection disabled.
	mux.HandleFunc("/api/graphql", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`)
	})
	// GET only.
	mux.HandleFunc("/query", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.Contains(graphQLQuery(r), "__schema") {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, schemaResponse)
	})
	// Pages that are not GraphQL, including one that answers like it.
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status":"ok"}`) })
	mux.HandleFunc("/graphql/v1", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"errors":[{"message":"404: Not found"}]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GraphQL{})
	got := map[string]map[string]string{}
	for _, f := range enginetest.Find(rep, ruleGraphQLIntrospection) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	// One finding per site, at the first endpoint; /query (GET only) is listed.
	if d := got["/graphql"]; d["method"] != "POST" || d["query_type"] != "Query" || d["mutation_type"] != "Mutation" ||
		d["types"] != "4" || d["also_at"] != srv.URL+"/query" {
		t.Errorf("/graphql: %v", d)
	}
	if len(got) != 1 {
		t.Errorf("findings: %v", got)
	}
	obs := map[string]string{}
	for _, o := range enginetest.Observations(rep, "graphql") {
		obs[strings.TrimPrefix(o.Subject, srv.URL)] = o.Value
	}
	if obs["/api/graphql"] != "introspection disabled" || obs["/graphql"] != "introspection enabled" || len(obs) != 3 {
		t.Errorf("observations: %v", obs)
	}
}

// fakeGraphQL answers the configuration probes as a GraphQL server would:
// introspection off; with open, suggestions, batching, form posts, and
// GraphiQL; without, none of them (Apollo Server's production defaults
// with hideSchemaDetailsFromClientErrors).
func fakeGraphQL(open bool) http.Handler {
	type op struct{ Query string }
	run := func(q string) map[string]any {
		switch {
		case strings.Contains(q, "__schema"):
			return map[string]any{"errors": []any{map[string]any{"message": "GraphQL introspection is not allowed"}}}
		case strings.Contains(q, "YwSuggest"):
			msg := `Cannot query field "userx" on type "Query".`
			if open {
				msg += ` Did you mean "user" or "users"?`
			}
			return map[string]any{"errors": []any{map[string]any{"message": msg}}}
		case strings.HasPrefix(strings.TrimSpace(q), "mutation"):
			return map[string]any{"data": map[string]any{"__typename": "Mutation"}}
		case strings.Contains(q, "YwAliases"):
			data := map[string]any{}
			for i := range 100 {
				data[fmt.Sprintf("a%d", i)] = "Query"
			}
			return map[string]any{"data": data}
		}
		return map[string]any{"data": map[string]any{"__typename": "Query"}}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			if open {
				fmt.Fprint(w, `<!doctype html><html><head><title>GraphiQL</title></head><body><div id="graphiql"></div></body></html>`)
			} else {
				fmt.Fprint(w, `<!doctype html><html><head><title>Apollo Server</title></head><body>Welcome</body></html>`)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		ct := r.Header.Get("Content-Type")
		if r.Method != http.MethodPost || (!open && ct != "application/json") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"errors":[{"message":"blocked as a potential Cross-Site Request Forgery (CSRF)"}]}`)
			return
		}
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(run(r.PostForm.Get("query")))
			return
		}
		b, _ := io.ReadAll(r.Body)
		var batch []op
		if json.Unmarshal(b, &batch) == nil {
			if !open {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"errors":[{"message":"Operation batching disabled."}]}`)
				return
			}
			var out []any
			for _, o := range batch {
				out = append(out, run(o.Query))
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		var one op
		_ = json.Unmarshal(b, &one)
		_ = json.NewEncoder(w).Encode(run(one.Query))
	})
}

func TestGraphQLConfiguration(t *testing.T) {
	t.Parallel()
	for _, open := range []bool{true, false} {
		t.Run(fmt.Sprint("open=", open), func(t *testing.T) {
			srv := httptest.NewServer(fakeGraphQL(open))
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GraphQL{})
			got := map[string]map[string]string{}
			for _, f := range rep.Findings {
				got[f.RuleID] = f.Evidence.Data
			}
			if !open {
				if len(got) != 0 {
					t.Errorf("findings on the hardened server: %v", got)
				}
				return
			}
			if d := got[ruleGraphQLSuggestions]; d["suggested"] != "user, users" {
				t.Errorf("suggestions: %v", d)
			}
			if d := got[ruleGraphQLIDE]; d["ide"] != "GraphiQL" {
				t.Errorf("IDE: %v", d)
			}
			if _, ok := got[ruleGraphQLBatching]; !ok {
				t.Error("batching not found")
			}
			if d := got[ruleGraphQLCSRF]; d["mutation_type"] != "Mutation" || !strings.HasPrefix(d["accepted"], "a form post") {
				t.Errorf("CSRF: %v", d)
			}
			for _, o := range rep.Observations {
				if o.Kind == "graphql" && strings.HasSuffix(o.Subject, "/graphql") && o.Data["aliases"] == "" {
					t.Errorf("aliases not recorded: %v", o.Data)
				}
			}
		})
	}
}

// TestGraphQLDepth: an endpoint (introspection on) that answers a query
// nested 13 levels deep has no depth limit; one that refuses it does.
func TestGraphQLDepth(t *testing.T) {
	t.Parallel()
	for _, limited := range []bool{false, true} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>home</html>") })
		mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
			q := graphQLQuery(r)
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "YwDepth") && limited:
				fmt.Fprint(w, `{"errors":[{"message":"Query has depth of 13, which exceeds max depth of 8"}]}`)
			case strings.Contains(q, "YwDepth"):
				fmt.Fprint(w, `{"data":{"__schema":{"types":[{"fields":null}]}}}`)
			case strings.Contains(q, "__schema"):
				fmt.Fprint(w, schemaResponse)
			default:
				fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
			}
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GraphQL{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGraphQLDepth)) == 1; got == limited {
			t.Errorf("limited=%v: no-depth-limit reported %v", limited, got)
		}
	}
}
