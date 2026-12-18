package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// ofbizSSRFSite is OFBiz; vulnerable fetches statsDecoratorLocation.
func ofbizSSRFSite(vulnerable bool, fetch func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "OFBiz.Visitor", Value: "1", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		if r.URL.Path == "/webtools/control/forgotPassword/StatsSinceStart" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			if vulnerable {
				fetch(r.PostForm.Get("statsDecoratorLocation"))
			}
		}
		fmt.Fprint(w, `<html>Powered by <a href="http://ofbiz.apache.org">Apache OFBiz.</a></html>`)
	})
}

func TestOFBizSSRF(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ vulnerable, oob, want bool }{
		{true, true, true}, {false, true, false}, {true, false, false},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(ofbizSSRFSite(tt.vulnerable, func(u string) { oobSrv.HitAll(u, "http", "192.0.2.50") }))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, OFBizSSRF{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleOFBizSSRF
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
