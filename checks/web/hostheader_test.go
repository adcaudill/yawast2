package web_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestHostHeader(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/forgot">Forgot password</a> <a href="/about">About</a></html>`)
	})
	// Builds the reset link from X-Forwarded-Host (as behind a proxy), else Host.
	mux.HandleFunc("/forgot", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if f := r.Header.Get("X-Forwarded-Host"); f != "" {
			host = f
		}
		fmt.Fprintf(w, `<html><p>We will email you a link: <a href="http://%s/reset?t=...">reset</a></p></html>`, html.EscapeString(host))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="https://www.example.com/">canonical</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, web.HostHeader{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.Key+" "+strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	for _, k := range []string{"Host /forgot", "X-Forwarded-Host /forgot"} {
		if d := got[k]; d["reflected_in"] != "link" || d["pages"] != "1" {
			t.Errorf("%s: %v", k, d)
		}
	}
	if len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
