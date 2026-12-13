package discovery

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

type paramPoints struct{ got *[]string }

func (paramPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.param-points", Name: "param points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c paramPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if len(p.Source) > 7 && p.Source[:7] == "params@" {
			*c.got = append(*c.got, p.Method+" "+p.URL.Path+" "+p.Name)
		}
	}
	return nil
}

func TestParams(t *testing.T) {
	t.Parallel()
	var deletes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/csp">csp</a> <a href="/report">report</a> <a href="/info">info</a> <a href="/notes">notes</a></html>`)
	})
	// DVWA's CSP page: a form with no fields; the page reads include.
	mux.HandleFunc("/csp", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><form method="POST" name="csp"><input type="button" value="Solve"></form>`+r.PostFormValue("include")+`</html>`)
	})
	// Reads debug without showing it.
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") != "" {
			fmt.Fprint(w, "<html><p>Report</p><pre>query took 3ms</pre></html>")
			return
		}
		fmt.Fprint(w, "<html><p>Report</p></html>")
	})
	// Shows its own URL (phpinfo's REQUEST_URI): no name is read.
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><td>REQUEST_URI</td><td>%s</td></html>", html.EscapeString(r.URL.RequestURI()))
	})
	// A form whose delete field the site uses; the name is never sent
	// anywhere.
	mux.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("delete") != "" {
			deletes.Add(1)
		}
		fmt.Fprint(w, `<html><form method="GET" action="/notes"><input name="note"><input type="checkbox" name="delete"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Crawl{MaxPages: 10}, Params{}, paramPoints{got: &got})
	slices.Sort(got)
	want := []string{"GET /report debug", "POST /csp include"}
	if !slices.Equal(got, want) {
		t.Errorf("points: %q, want %q", got, want)
	}
	if deletes.Load() != 0 {
		t.Errorf("delete was sent %d times", deletes.Load())
	}
	var items []string
	for _, o := range enginetest.Observations(rep, "injection.params") {
		items = append(items, o.Items...)
	}
	if len(items) != 2 {
		t.Errorf("observation: %q", items)
	}
}
