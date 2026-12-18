package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// apisixDashboardSite is the dashboard at version; open exports without a
// token.
func apisixDashboardSite(version string, open bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apisix/admin/tool/version":
			fmt.Fprintf(w, `{"code":0,"data":{"commit_hash":"0e85347","version":%q}}`, version)
		case "/apisix/admin/migrate/export":
			if open {
				fmt.Fprint(w, `{"Consumers":[{"username":"u","plugins":{"key-auth":{"key":"secret"}}}],"Routes":[]}`+"\x01\x02\x03\x04")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"code":4107,"message":"request unauthorized"}`)
		case "/apisix/admin/routes":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			fmt.Fprint(w, "<html><title>Apache APISIX Dashboard</title></html>")
		}
	})
}

func TestAPISIXDashboard(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version string
		open    bool
		want    bool
	}{{"2.9.0", true, true}, {"2.9.0", false, false}, {"2.10.1", true, false}} {
		srv := httptest.NewServer(apisixDashboardSite(tt.version, tt.open))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, APISIXDashboard{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleAPISIXDashboard
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
		if got && rep.Findings[0].Evidence.Response != nil && rep.Findings[0].Evidence.Response.Body != "" {
			t.Errorf("the configuration was kept in the evidence")
		}
	}
}
