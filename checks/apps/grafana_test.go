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

// grafanaSite is Grafana: the root redirects to /login; a plugin path with
// ../ reaches the defaults (vulnerable) or isn't found.
func grafanaSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.EscapedPath(); {
		case p == "/":
			http.Redirect(w, r, "/login", http.StatusFound)
		case p == "/login":
			fmt.Fprint(w, `<script>window.grafanaBootData = {"settings":{"buildInfo":{"commit":"x","version":"8.2.6"}}}</script>`)
		case strings.HasPrefix(p, "/public/plugins/alertlist/../") && vulnerable:
			fmt.Fprint(w, "##################### Grafana Configuration Defaults #####################\n#\napp_mode = production\n")
		case strings.HasPrefix(p, "/public/plugins/"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"Plugin file not found"}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestGrafanaTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(grafanaSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GrafanaTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleGrafanaTraversal
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
