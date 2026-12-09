package ssi_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/ssi"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	setEcho   = regexp.MustCompile(`<!--#set var="(\w+)" value="(\w+)" --><!--#echo var="(\w+)" -->`)
	directive = regexp.MustCompile(`<!--#\w+[^>]*-->`)
	esiRemove = regexp.MustCompile(`<esi:remove>.*?</esi:remove>`)
)

// apache processes set and echo, and answers other directives with its
// error text; iis has no set (an error for it too); edge processes ESI.
func process(kind, s string) string {
	switch kind {
	case "apache":
		s = setEcho.ReplaceAllString(s, "$2")
		return directive.ReplaceAllString(s, "[an error occurred while processing this directive]")
	case "iis":
		return directive.ReplaceAllString(s, "[an error occurred while processing this directive]")
	case "edge":
		return esiRemove.ReplaceAllString(s, "")
	}
	return s
}

func TestSSI(t *testing.T) {
	mux := http.NewServeMux()
	kinds := []string{"apache", "iis", "edge", "plain"}
	for _, k := range kinds {
		mux.HandleFunc("/"+k, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, process(k, "<p>Results for "+r.URL.Query().Get("q")+"</p>")) //nolint:gosec // a test server that reflects, by design
		})
	}
	// The page shows SSI's error text anyway: nothing to conclude.
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "[an error occurred while processing this directive]<p>"+r.URL.Query().Get("q")+"</p>") //nolint:gosec // a test server that reflects, by design
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		for _, k := range append(kinds, "broken") {
			fmt.Fprintf(w, `<a href="/%s?q=x">x</a>`, k)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, ssi.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[path] += f.RuleID + " " + f.Evidence.Data["technique"]
	}
	want := map[string]string{
		"/apache": "inject.ssi set and echo",
		"/iis":    "inject.ssi error",
		"/edge":   "inject.esi remove",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %q, want %q", p, got[p], w)
		}
	}
	for p, g := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("false positive: %s %s", p, g)
		}
	}
}
