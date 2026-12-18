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

// flinkSite is Flink's REST API at version; vulnerable serves passwd
// through the log handler.
func flinkSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/config":
			fmt.Fprintf(w, `{"refresh-interval":3000,"flink-version":%q}`, version)
		case vulnerable && r.RequestURI == flinkRead:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html>Apache Flink Web Dashboard</html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestFlink(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.11.2", true, true}, {"1.11.2", false, false}, {"1.11.3", true, false}} {
		srv := httptest.NewServer(flinkSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Flink{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleFlinkRead
		if got != tt.want {
			t.Errorf("%s vulnerable %v: %v", tt.version, tt.vulnerable, rep.Findings)
		}
	}
}
