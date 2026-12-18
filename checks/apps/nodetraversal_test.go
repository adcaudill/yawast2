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

// nodeSite is Express with /assets/; vulnerable serves passwd through the
// climb.
func nodeSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		switch {
		case r.RequestURI == "/":
			fmt.Fprint(w, `<html><script src="/assets/app.js"></script></html>`)
		case vulnerable && r.RequestURI == "/assets/"+nodeTraversals[0]:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestNodeTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(nodeSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, NodeTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleNodeTraversal
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
