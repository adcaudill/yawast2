package jsoninj_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/jsoninj"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestJSONInjection(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/concat": // the value joined in as it is
			fmt.Fprintf(w, `{"query":"%s","results":[]}`, q)
		case "/half": // quotes kept, backslashes doubled: still breaks
			fmt.Fprintf(w, `{"query":"%s","results":[],}`, strings.ReplaceAll(q, `\`, `\\`))
		case "/safe":
			_ = json.NewEncoder(w).Encode(map[string]any{"query": q, "results": []string{}})
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `{"query":"%s"}`, q)
		}
	}))
	defer srv.Close()
	for _, c := range []struct{ path, want string }{{"/concat", "certain"}, {"/half", ""}, {"/safe", ""}, {"/html", ""}} {
		u, _ := url.Parse(srv.URL + c.path + "?q=shoes")
		p := inject.Point{Method: "GET", URL: u, Name: "q", Value: "shoes", Location: inject.LocQuery}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, enginetest.Seed{Points: []inject.Point{p}}, jsoninj.Check{})
		fs := enginetest.Find(rep, "inject.json")
		got := ""
		if len(fs) == 1 {
			got = fmt.Sprint(fs[0].Confidence)
		}
		if len(fs) > 1 || got != c.want {
			t.Errorf("%s: %q %+v", c.path, got, fs)
		}
	}
}
