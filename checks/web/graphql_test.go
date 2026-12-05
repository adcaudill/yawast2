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
