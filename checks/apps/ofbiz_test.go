package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// ofbizSite is OFBiz on Tomcat (the root is Tomcat's 404): webtools'
// main page, ping (open, behind the login check, or passed by the bypass),
// and XML-RPC (open, behind the login check, or gone).
func ofbizSite(release string, pingOpen, bypass, xmlrpc bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passed := bypass && r.URL.Query().Get("requirePasswordChange") == "Y"
		login := `<!-- Begin Screen component://common/widget/CommonScreens.xml#login --><form>login</form>`
		switch p := r.URL.Path; {
		case p == "/webtools/control/main":
			fmt.Fprintf(w, `<html><span><a href="http://ofbiz.apache.org" target="_blank">Apache OFBiz.</a> Release %s </span></html>`, release)
		case p == "/webtools/control/ping":
			if pingOpen || passed {
				fmt.Fprint(w, "  PONG\n")
				return
			}
			fmt.Fprint(w, login)
		case strings.HasPrefix(p, "/webtools/control/xmlrpc"):
			if !xmlrpc {
				http.Error(w, "<html>500 Internal error</html>", http.StatusInternalServerError)
				return
			}
			if !pingOpen && (!passed || !strings.HasSuffix(p, ";/")) {
				fmt.Fprint(w, login)
				return
			}
			fmt.Fprint(w, `<?xml version="1.0"?><methodResponse><fault><value><string>Failed to read XML-RPC request</string></value></fault></methodResponse>`)
		default:
			w.Header().Set("Server", "Apache-Coyote/1.1")
			http.Error(w, "<html><h3>Apache Tomcat/9.0.29</h3></html>", http.StatusNotFound)
		}
	})
}

func TestOFBiz(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		release                  string
		pingOpen, bypass, xmlrpc bool
		want                     string
	}{
		{"17.12.01", true, false, true, "[app.ofbiz.cve-2020-9496 firm]"},
		{"18.12", false, true, true, "[app.ofbiz.cve-2023-49070 firm app.ofbiz.cve-2023-51467 certain]"},
		{"18.12", false, true, false, "[app.ofbiz.cve-2023-51467 certain]"},
		{"18.12", false, false, false, "[]"},
	} {
		srv := httptest.NewServer(ofbizSite(tt.release, tt.pingOpen, tt.bypass, tt.xmlrpc))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, OFBiz{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+" "+f.Confidence.String())
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s ping open %v, bypass %v, XML-RPC %v: %v, want %s", tt.release, tt.pingOpen, tt.bypass, tt.xmlrpc, got, tt.want)
		}
	}
}
