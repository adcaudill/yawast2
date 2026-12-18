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

// springJettySite serves passwd for the raw UTF-8 climb when vulnerable.
func springJettySite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.RequestURI == springJettyRead && vulnerable:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html>app</html>")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}

func TestSpringJettyTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(springJettySite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, SpringJettyTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleSpringJetty
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
