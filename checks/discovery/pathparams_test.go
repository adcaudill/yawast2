package discovery_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestPathParams(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/item/42">a</a> <a href="/item/43">b</a> <a href="/safe/item/42">c</a> <a href="/about">d</a>`)
	})
	mux.HandleFunc("/item/{id}", func(w http.ResponseWriter, r *http.Request) {
		if id := r.PathValue("id"); strings.Count(id, "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1", html.EscapeString(id))
			return
		}
		fmt.Fprint(w, "an item")
	})
	mux.HandleFunc("/safe/item/{id}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "an item") })
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "about") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2},
		discovery.PathParams{}, sqli.Check{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Location.Parameter+" "+f.Location.ParameterIn)
	}
	if len(got) != 1 || got[0] != "path[item/{}] path" {
		t.Errorf("findings: %v", got)
	}
}
