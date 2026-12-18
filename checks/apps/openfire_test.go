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

// openfireSite is Openfire's console at version; vulnerable serves the log
// viewer through the setup path.
func openfireSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login.jsp":
			fmt.Fprintf(w, "<html><title>Openfire Admin Console</title>Openfire, Version: %s</html>", version)
		case r.RequestURI == openfireBypass && vulnerable:
			fmt.Fprint(w, "<html><head><title>openfire.log</title></head><pre>secret log line</pre></html>")
		default:
			http.Redirect(w, r, "/login.jsp?url="+r.URL.Path, http.StatusFound)
		}
	})
}

func TestOpenfire(t *testing.T) { // not parallel: swaps openfireBypass
	// Go's server refuses %u002e; the probe's shape is the same.
	saved := openfireBypass
	openfireBypass = "/setup/setup-s/%2e%2e/%2e%2e/log.jsp" //nolint:gosec // a path, not a credential
	defer func() { openfireBypass = saved }()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"4.7.4", true, true}, {"4.7.4", false, false}, {"4.7.5", true, false}} {
		srv := httptest.NewServer(openfireSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Openfire{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleOpenfireSetup
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
		if got && rep.Findings[0].Evidence.Response != nil && rep.Findings[0].Evidence.Response.Body != "" {
			t.Errorf("the log was kept in the evidence")
		}
	}
}
