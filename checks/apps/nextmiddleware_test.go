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

// nextSite is a Next.js app whose middleware sends visitors without a
// session to /login, skipped (vulnerable) when x-middleware-subrequest
// names it as releases 14 and 15 read it.
func nextSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Next.js")
		skip := vulnerable && r.Header.Get("X-Middleware-Subrequest") == nextSubrequest[0]
		if r.URL.Path == "/" && !skip {
			http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, `<html><script src="/_next/static/chunks/main.js"></script>page</html>`)
	})
}

func TestNextMiddleware(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(nextSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, NextMiddleware{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleNextMiddleware
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
