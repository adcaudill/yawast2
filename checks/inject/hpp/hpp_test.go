package hpp_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/hpp"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestHPP(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/escaped": // HTML-encoded only: & becomes &amp;, still a separator
			fmt.Fprintf(w, `<a href="/results?q=%s&page=2">Next</a>`, html.EscapeString(q))
		case "/form": // in a form's action
			fmt.Fprintf(w, `<form action="/vote?item=%s&dir=up" method="post"></form>`, html.EscapeString(q))
		case "/encoded": // URL-encoded: one parameter
			fmt.Fprintf(w, `<a href="/results?q=%s&page=2">Next</a>`, html.EscapeString(url.QueryEscape(q)))
		case "/text": // shown as text, not in a URL
			fmt.Fprintf(w, `<p>You searched for %s</p>`, html.EscapeString(q))
		}
	}))
	defer srv.Close()
	for _, c := range []struct {
		path string
		want int
	}{{"/escaped", 1}, {"/form", 1}, {"/encoded", 0}, {"/text", 0}} {
		u, _ := url.Parse(srv.URL + c.path + "?q=shoes")
		seed := enginetest.Seed{Points: []inject.Point{{Method: "GET", URL: u, Location: inject.LocQuery, Name: "q", Value: "shoes"}}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, seed, hpp.Check{})
		if fs := enginetest.Find(rep, "inject.hpp.client"); len(fs) != c.want {
			t.Errorf("%s: %d findings: %+v", c.path, len(fs), fs)
		}
	}
}
