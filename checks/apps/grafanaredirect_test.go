package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// grafanaRedirectSite is Grafana (its root redirecting to /login);
// vulnerable redirects the cleaned static path.
func grafanaRedirectSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			http.Redirect(w, r, "/login", http.StatusFound)
		case strings.HasPrefix(r.RequestURI, "/public/..%2F%5c"):
			if !vulnerable {
				w.Header().Set("Location", "/")
				w.WriteHeader(http.StatusFound)
				return
			}
			rest, _ := url.PathUnescape(strings.TrimPrefix(r.RequestURI, "/public/..%2F"))
			host, _, _ := strings.Cut(rest, "/")
			w.Header().Set("Location", "/"+host+"/?/../../")
			w.WriteHeader(http.StatusFound)
		default:
			fmt.Fprint(w, `<html><script>window.grafanaBootData = {};</script></html>`)
		}
	})
}

func TestGrafanaRedirect(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(grafanaRedirectSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GrafanaRedirect{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleGrafanaRedirect
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
