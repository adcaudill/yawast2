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

// jettyConcatSite is Jetty 9.4.40 with ConcatServlet at /static;
// vulnerable decodes twice.
func jettyConcatSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Jetty(9.4.40.v20210413)")
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><link rel="stylesheet" href="/static?/css/base.css&/css/app.css"></html>`)
		case r.URL.Path == "/static" && r.URL.RawQuery == "/%2557EB-INF/web.xml" && vulnerable:
			fmt.Fprint(w, `<web-app version="3.1"></web-app>`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestJettyConcat(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(jettyConcatSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JettyConcat{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleJettyConcat
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
