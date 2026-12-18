package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// weblogicSite is WebLogic: console bypassed (console), wls-wsat
// unpatched (wsat, looking up the hosts it's given).
func weblogicSite(console, wsat bool, lookup func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.EscapedPath() == "/console/css/%252e%252e%252fconsole.portal":
			if !console {
				http.Redirect(w, r, "/console/login/LoginForm.jsp", http.StatusFound)
				return
			}
			if _, err := r.Cookie("ADMINCONSOLESESSION"); err != nil || r.URL.Query().Get("_pageLabel") == "" {
				http.SetCookie(w, &http.Cookie{Name: "ADMINCONSOLESESSION", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
				http.Redirect(w, r, "/console/%2e%2e%2fconsole.portal?_nfpb=true&_pageLabel=HomePage1", http.StatusFound)
				return
			}
			fmt.Fprint(w, "<html><title>Home Page - base_domain - WLS Console</title><a>Log Out</a></html>")
		case r.URL.Path == "/wls-wsat/CoordinatorPortType":
			b, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusInternalServerError)
			if !wsat {
				fmt.Fprint(w, "<faultstring>Invalid element name. invalid element name is: void</faultstring>")
				return
			}
			lookup(string(b))
			fmt.Fprint(w, "<faultstring>0</faultstring>")
		case strings.HasPrefix(r.URL.Path, "/console/login"):
			fmt.Fprint(w, "<html>Oracle WebLogic Server Administration Console</html>")
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<html><h2>Error 404--Not Found</h2></html>")
		}
	})
}

func TestWebLogic(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		console, wsat, oob bool
		want               string
	}{
		{true, true, false, "[app.weblogic.cve-2017-10271:firm app.weblogic.cve-2020-14882:certain]"},
		{true, true, true, "[app.weblogic.cve-2017-10271:certain app.weblogic.cve-2020-14882:certain]"},
		{false, false, true, "[]"},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(weblogicSite(tt.console, tt.wsat, func(s string) { oobSrv.HitAll(s, "dns", "192.0.2.50") }))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, WebLogic{})
		srv.Close()
		got := []string{}
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+":"+f.Confidence.String())
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}
