package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// kubioSite is WordPress with Kubio at version; vulnerable includes the
// classic-template parameter's file.
func kubioSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-content/plugins/kubio/readme.txt" {
			fmt.Fprintf(w, "=== Kubio AI Page Builder ===\nStable tag: %s\n", version)
			return
		}
		q := r.URL.Query()
		if vulnerable && q.Get("__kubio-site-edit-iframe-preview") == "1" &&
			strings.HasSuffix(q.Get("__kubio-site-edit-iframe-classic-template"), "/etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/kubio/style.css"></head></html>`)
	})
}

func TestWordPressKubio(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version          string
		vulnerable, want bool
	}{
		{"2.5.1", true, true}, {"2.5.1", false, false}, {"2.5.2", true, false},
	} {
		srv := httptest.NewServer(kubioSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressKubio{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleWPKubio
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
