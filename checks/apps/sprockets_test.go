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

// sprocketsSite is a Rails app compiling assets live; vulnerable climbs
// out of the load path.
func sprocketsSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Runtime", "0.01")
		w.Header().Set("X-Request-Id", "abc")
		switch {
		case r.RequestURI == "/assets/file:%2f%2f/etc/passwd":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "<pre>/etc/passwd is no longer under a load path: /srv/app/assets/images, /srv/app/assets/javascripts</pre>")
		case vulnerable && strings.HasPrefix(r.RequestURI, "/assets/file:%2f%2f/srv/app/assets/images/%252e%252e/") &&
			strings.HasSuffix(r.RequestURI, "/etc/passwd"):
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html>Rails</html>")
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})
}

func TestSprockets(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(sprocketsSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Sprockets{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleSprockets
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
