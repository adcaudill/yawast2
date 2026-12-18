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

// budibaseSite is Budibase at version; vulnerable lets a webhook path in
// the query string past authorization.
func budibaseSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/system/status":
			fmt.Fprintf(w, `{"health":{"passing":true},"version":%q}`, version)
		case "/api/integrations":
			if vulnerable && strings.Contains(r.URL.RawQuery, "webhooks/trigger") {
				fmt.Fprint(w, `{"POSTGRES":{"friendlyName":"PostgreSQL"}}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"No user info found","status":401}`)
		default:
			fmt.Fprint(w, "<html>Budibase</html>")
		}
	})
}

func TestBudibaseWebhook(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version          string
		vulnerable, want bool
	}{
		{"3.31.4", true, true}, {"3.31.6", true, true}, {"3.31.4", false, false}, {"3.31.7", true, false},
	} {
		srv := httptest.NewServer(budibaseSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, BudibaseWebhook{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleBudibaseWebhook
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
