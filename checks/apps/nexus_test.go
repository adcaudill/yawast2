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

// nexusSite is Nexus 3.68.0; vulnerable serves passwd through the path.
func nexusSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Nexus/3.68.0-04 (OSS)")
		switch {
		case vulnerable && r.RequestURI == nexusRead:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html>Nexus Repository Manager</html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestNexusTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(nexusSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, NexusTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleNexusTraversal
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
