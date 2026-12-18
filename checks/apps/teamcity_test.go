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

// teamcitySite is TeamCity; vulnerable forwards a missing page's jsp.
func teamcitySite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		switch {
		case r.URL.Path == "/app/rest/server":
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, "/yw") && r.URL.RawQuery == "jsp=/app/rest/server;.jsp":
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "Access denied")
				return
			}
			fmt.Fprint(w, `<?xml version="1.0"?><server version="2023.11.3 (build 147512)" versionMajor="2023"/>`)
		default:
			fmt.Fprint(w, "<html><title>Log in to TeamCity</title></html>")
		}
	})
}

func TestTeamCity(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(teamcitySite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TeamCity{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleTeamCityBypass
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
