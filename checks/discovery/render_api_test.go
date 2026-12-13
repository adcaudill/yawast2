package discovery_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const sqlError = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"

// apiScript calls the app's JSON API, as single-page apps do: a GET with a
// query parameter, and a POST with a JSON body. Both are injectable.
const apiScript = `(function () {
  document.getElementById("root").textContent = "Loading...";
  fetch("/api/products?category=widgets", {headers: {"Accept": "application/json", "X-App-Version": "2.1"}});
  fetch("/api/featured", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({filter: {limit: 3, tag: "new"}})});
})();`

func newAPISPA(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, apiScript)
	})
	mux.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-App-Version") == "" {
			http.Error(w, `{"error":"client version required"}`, http.StatusBadRequest)
			return
		}
		if strings.Count(r.URL.Query().Get("category"), "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":%q}`, sqlError)
			return
		}
		fmt.Fprint(w, `[{"id":1}]`)
	})
	mux.HandleFunc("POST /api/featured", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Filter struct {
				Limit any    `json:"limit"`
				Tag   string `json:"tag"`
			} `json:"filter"`
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
			return
		}
		if strings.Count(fmt.Sprint(body.Filter.Limit), "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":%q}`, sqlError)
			return
		}
		fmt.Fprint(w, `[]`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, spaShell)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRenderAPIPoints(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := newAPISPA(t)
	for _, c := range []struct {
		level engine.Intrusiveness
		want  string
	}{
		{engine.Safe, "query:category"},                             // GET: safe
		{engine.Intrusive, "body-json:filter.limit query:category"}, // POST bodies: intrusive only
	} {
		rep := enginetest.Run(t, srv.URL+"/", c.level, recon.Root{}, discovery.Crawl{MaxPages: 10}, discovery.Render{}, sqli.Check{})
		if !browserAvailable(rep) {
			t.Skip("no browser")
		}
		var got []string
		for _, f := range enginetest.Find(rep, "inject.sqli") {
			got = append(got, f.Location.ParameterIn+":"+f.Location.Parameter)
		}
		sort.Strings(got)
		if strings.Join(got, " ") != c.want {
			t.Errorf("level %v: %v, want %s", c.level, got, c.want)
		}
	}
}
