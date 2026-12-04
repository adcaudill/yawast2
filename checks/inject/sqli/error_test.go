package sqli_test

import (
	"fmt"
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

const mysqlErr = "You have an error in your SQL syntax; check the manual"

// newApp serves a page linking to a vulnerable GET endpoint, a vulnerable
// POST form, and an endpoint whose error is present even without injection.
func newApp() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/item?id=1">item</a> <a href="/broken?q=x">broken</a>
			<form method="post" action="/search"><input name="query"><input type="submit"></form>`)
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			fmt.Fprint(w, mysqlErr)
			return
		}
		fmt.Fprint(w, "item 1")
	})
	mux.HandleFunc("/broken", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, mysqlErr) // always errors: must not be reported
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.PostFormValue("query"), "'") {
			fmt.Fprint(w, mysqlErr)
		}
	})
	return httptest.NewServer(mux)
}

func checks() []engine.Check {
	return []engine.Check{recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, sqli.ErrorBased{}}
}

func TestErrorBasedSafeLevel(t *testing.T) {
	srv := newApp()
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, checks()...)
	fs := enginetest.Find(rep, "inject.sqli.error-based")
	if len(fs) != 1 {
		t.Fatalf("want 1 finding (GET only at safe level), got %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Location.Parameter != "id" || f.Location.ParameterIn != "query" || f.Evidence.Data["dbms"] != "MySQL" {
		t.Errorf("unexpected finding: %+v", f.Location)
	}
}

func TestErrorBasedIntrusiveIncludesPOST(t *testing.T) {
	srv := newApp()
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, checks()...)
	got := map[string]bool{}
	for _, f := range enginetest.Find(rep, "inject.sqli.error-based") {
		got[f.Location.Method+" "+f.Location.Parameter] = true
	}
	want := map[string]bool{"GET id": true, "POST query": true}
	if len(got) != len(want) || !got["GET id"] || !got["POST query"] {
		t.Errorf("got %v, want %v", got, want)
	}
}
