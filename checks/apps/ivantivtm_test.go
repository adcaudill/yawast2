package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func ivantiVTMSite(bypass bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apps/zxtm/login.cgi":
			fmt.Fprint(w, "<html><title>Login (Pulse Secure Virtual Traffic Manager)</title></html>")
		case "/apps/zxtm/wizard.fcgi":
			if bypass && r.URL.Query().Get("error") == "1" {
				fmt.Fprint(w, `<div class="wizardtitletext">0</div><input name="form_newusername"><input name="form_create_user">`)
				return
			}
			http.Redirect(w, r, "/apps/zxtm/login.cgi", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestIvantiVTM(t *testing.T) {
	t.Parallel()
	for _, bypass := range []bool{true, false} {
		srv := httptest.NewServer(ivantiVTMSite(bypass))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, IvantiVTM{})
		srv.Close()
		if got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleIvantiVTMWizard; got != bypass {
			t.Errorf("bypass %v: %v", bypass, rep.Findings)
		}
	}
}
