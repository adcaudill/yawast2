package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGrafanaSQL: a Grafana whose SQL expressions run DuckDB's read_blob
// for the scan's user is reported; without credentials (401) it is noted,
// and a fixed one isn't reported.
func TestGrafanaSQL(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name             string
		vulnerable, auth bool
	}{{"11.0.0", true, true}, {"no credentials", true, false}, {"11.0.6", false, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/login":
				fmt.Fprint(w, `<html><head><title>Grafana</title></head><body>window.grafanaBootData = {}</body></html>`)
			case "/api/ds/query":
				if !tt.auth {
					http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
					return
				}
				b, _ := io.ReadAll(r.Body)
				if tt.vulnerable && strings.Contains(string(b), "read_blob('/etc/passwd')") {
					fmt.Fprint(w, `{"results":{"A":{"frames":[{"data":{"values":[["root:x:0:0:root:/root:/bin/bash\\x0Adaemon:x:1:1"]]}}]}}}`)
					return
				}
				http.Error(w, `{"message":"Query data error"}`, http.StatusBadRequest)
			default:
				w.Header().Set("Location", "/login")
				w.WriteHeader(http.StatusFound)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GrafanaSQL{})
		srv.Close()
		want := tt.vulnerable && tt.auth
		if got := len(enginetest.Find(rep, ruleGrafanaSQL)) == 1; got != want {
			t.Errorf("%s: reported %v", tt.name, got)
		}
	}
}
