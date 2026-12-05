package crlf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/crlf"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// splitHeader writes v into a header as a vulnerable server would: line
// breaks end the header, and the lines after them become headers of their
// own. (Go's server would turn them into spaces, so it is simulated.)
func splitHeader(w http.ResponseWriter, name, v string, breaks string) {
	lines := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(breaks, r) })
	if len(lines) == 0 {
		return
	}
	w.Header().Set(name, lines[0])
	for _, l := range lines[1:] {
		if k, val, ok := strings.Cut(l, ": "); ok {
			w.Header().Set(k, val)
		}
	}
}

func TestCRLF(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/lang?set=en">a</a> <a href="/lf?set=en">b</a> <a href="/safe?set=en">c</a> <a href="/page?q=x">d</a>`)
	})
	mux.HandleFunc("/lang", func(w http.ResponseWriter, r *http.Request) {
		splitHeader(w, "Content-Language", r.URL.Query().Get("set"), "\r\n")
	})
	// Splits only on a bare LF.
	mux.HandleFunc("/lf", func(w http.ResponseWriter, r *http.Request) {
		splitHeader(w, "Content-Language", strings.ReplaceAll(r.URL.Query().Get("set"), "\r", ""), "\n")
	})
	// Writes the value into a header, but Go turns line breaks into spaces.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Language", r.URL.Query().Get("set"))
	})
	// Not written into a header at all.
	mux.HandleFunc("/page", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "page") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, crlf.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"]
	}
	if got["/lang"] != "crlf" || got["/lf"] != "crlf" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
