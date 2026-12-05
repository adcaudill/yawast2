package apps_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/apps"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestDebugMode(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/report">r</a>`) })
	// A Rails development error page on a crawled page.
	mux.HandleFunc("/report", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<html><head><title>Action Controller: Exception caught</title></head><body>NoMethodError</body></html>")
	})
	// Django's debug 404 for every unknown path (seen by the soft-404 probes).
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "<p>Using the URLconf defined in <code>shop.urls</code>, Django tried these URL patterns</p>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2},
		discovery.Files{}, apps.DebugMode{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, "app.debug-mode") {
		got[f.Key] = strings.TrimPrefix(f.Location.URL, srv.URL)
	}
	if got["Rails"] != "/report" || got["Django"] == "" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
