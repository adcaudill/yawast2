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

// nginxRangeSite is nginx 1.13.2 serving / from its cache (cached); vulnerable
// answers the overflowing ranges with the cache file's header.
func nginxRangeSite(cached, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.13.2")
		if cached {
			w.Header().Set("X-Proxy-Cache", "HIT")
		}
		if rng := r.Header.Get("Range"); rng != "" && strings.Contains(rng, ",-") {
			if vulnerable {
				w.WriteHeader(http.StatusPartialContent)
				fmt.Fprint(w, "--000001\r\nContent-Range: bytes -605-20/21\r\n\r\n\x00\x00\x05\nKEY: http://backend/\nHTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\n")
				return
			}
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		fmt.Fprint(w, "<html>hello nginx</html>")
	})
}

func TestNginxRange(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ cached, vulnerable, want bool }{
		{true, true, true}, {false, true, false}, {true, false, false},
	} {
		srv := httptest.NewServer(nginxRangeSite(tt.cached, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, NginxRange{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleNginxRange
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
		if got && rep.Findings[0].Evidence.Response != nil && rep.Findings[0].Evidence.Response.Body != "" {
			t.Errorf("the cache file's header was kept in the evidence")
		}
	}
}
