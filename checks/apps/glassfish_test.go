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

// glassfishSite is GlassFish's admin listener; vulnerable serves passwd
// through the overlong dots.
func glassfishSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "GlassFish Server Open Source Edition  4.1")
		switch {
		case r.RequestURI == glassfishRead && vulnerable:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.RequestURI == glassfishRead:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			fmt.Fprint(w, "<html>GlassFish Console</html>")
		}
	})
}

func TestGlassFishTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(glassfishSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GlassFishTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleGlassFishTraversal
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
