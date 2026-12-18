package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// jettySite serves web.xml through the raw paths in open.
func jettySite(open ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Jetty(9.4.40.v20210413)")
		for _, p := range open {
			if r.RequestURI == p {
				fmt.Fprint(w, `<web-app version="3.1"></web-app>`)
				return
			}
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html>jetty</html>")
	})
}

func TestJettyWebInf(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		open []string
		want []string
	}{
		// Go's server refuses %u002e, so the test serves .%00 for 34429.
		{[]string{"/%2e/WEB-INF/web.xml", "/.%00/WEB-INF/web.xml"}, []string{ruleJetty28164, ruleJetty34429}},
		{[]string{"/.%00/WEB-INF/web.xml"}, []string{ruleJetty34429}},
		{nil, nil},
		{[]string{"/WEB-INF/web.xml", "/%2e/WEB-INF/web.xml"}, nil}, // served anyway: not a bypass
	} {
		srv := httptest.NewServer(jettySite(tt.open...))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JettyWebInf{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("%v: %v, want %v", tt.open, got, tt.want)
		}
	}
}
