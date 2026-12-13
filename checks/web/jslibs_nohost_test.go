package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
	rulecat "github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestJSLibraries(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head>
			<script src="/js/app.js"></script>
			<script src="https://cdn.example.com/libs/jquery/1.12.4/jquery.min.js"></script>
			<script src="/js/jquery-3.7.1.min.js"></script>
			<script src="/js/jquery-3a7f9c2e1b.js"></script>
			</head></html>`)
	})
	// Same-origin bundle identified by content (its name says nothing).
	mux.HandleFunc("/js/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, "/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(){})();")
	})
	mux.HandleFunc("/js/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, "(function(){})();")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 1}, JSLibraries{})
	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Key] = f
	}
	if f, ok := got["jquery@1.8.3"]; !ok || f.Evidence.Data["detection"] != "filecontent" ||
		f.Confidence != finding.ConfidenceFirm || f.Evidence.Data["fixed_in"] == "" || f.Evidence.Data["identifiers"] == "" {
		t.Errorf("jquery 1.8.3: %+v", f.Evidence.Data)
	}
	if f, ok := got["jquery@1.12.4"]; !ok || f.Evidence.Data["detection"] != "uri" || f.Confidence != finding.ConfidenceTentative {
		t.Errorf("jquery 1.12.4 (CDN, by URL): %+v", f.Evidence.Data)
	}
	if len(got) != 2 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	found := false
	for _, ds := range rep.DataSources {
		found = found || ds.Name == "retire.js"
	}
	if !found {
		t.Errorf("retire.js not recorded in data sources: %+v", rep.DataSources)
	}
}

// noHostServer leaks an internal address only to requests without Host.
func noHostServer(leak bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if leak && r.Host == "" {
			if r.URL.Path == "/docs" {
				w.Header().Set("Location", "http://10.8.0.15/docs/")
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
		}
		if strings.HasSuffix(r.URL.Path, "/") || r.URL.Path == "/docs/index.html" {
			fmt.Fprint(w, `<a href="/docs/index.html">docs</a>`)
			return
		}
		http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
	}))
}

func TestNoHost(t *testing.T) {
	t.Parallel()
	srv := noHostServer(true)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, NoHost{})
	if len(rep.Findings) != 1 {
		t.Fatalf("findings: %v", enginetest.RuleIDs(rep))
	}
	d := rep.Findings[0].Evidence.Data
	if d["ip"] != "10.8.0.15" || d["found_in"] != "Location header" || d["path"] != "/docs" {
		t.Errorf("finding data: %v", d)
	}
	if req := rep.Findings[0].Evidence.Request; req.Headers["Host"] != nil {
		t.Errorf("request evidence should show no Host: %v", req.Headers)
	}

	quiet := noHostServer(false)
	defer quiet.Close()
	if rep := enginetest.Run(t, quiet.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, NoHost{}); len(rep.Findings) != 0 {
		t.Errorf("non-leaking server: %v", enginetest.RuleIDs(rep))
	}
}

// TestNoHostThroughProxy runs the whole check through a logging proxy, as
// when scanning via Burp: the hand-built requests must cross the proxy (in a
// CONNECT tunnel, so they arrive unmodified) and still find the leak.
func TestNoHostThroughProxy(t *testing.T) {
	t.Parallel()
	srv := noHostServer(true)
	defer srv.Close()
	p := httpxtest.NewProxy()
	defer p.Close()
	opts := httpx.DefaultOptions()
	opts.Proxy = p.URL
	client, err := httpx.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := rulecat.Default()
	u, _ := url.Parse(srv.URL + "/")
	rep, err := engine.Run(context.Background(), engine.Config{Target: u, Level: engine.Safe, HTTP: client, Catalog: cat,
		Checks: []engine.Check{recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, NoHost{}}})
	if err != nil {
		t.Fatal(err)
	}
	if ids := enginetest.RuleIDs(rep); len(ids) != 1 || ids[0] != ruleNoHostIP {
		t.Fatalf("findings: %v", ids)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	if tunnels := p.Tunnels(); len(tunnels) == 0 || tunnels[0] != host {
		t.Errorf("no-Host requests did not cross the proxy: tunnels = %v", tunnels)
	}
	if len(p.Forwarded()) == 0 {
		t.Error("ordinary requests did not cross the proxy")
	}
}
