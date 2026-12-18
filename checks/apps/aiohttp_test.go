package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// aiohttpSite is aiohttp 3.9.1 serving /static/; vulnerable climbs out.
func aiohttpSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Python/3.11 aiohttp/3.9.1")
		switch {
		case r.RequestURI == "/":
			fmt.Fprint(w, `<html><script src="/static/app.js"></script></html>`)
		case vulnerable && strings.HasPrefix(r.RequestURI, "/static/../") && strings.HasSuffix(r.RequestURI, "/etc/passwd"):
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestAiohttpStatic(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(aiohttpSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, AiohttpStatic{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleAiohttpStatic
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
