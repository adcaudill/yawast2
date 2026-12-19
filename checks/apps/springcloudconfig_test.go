package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSpringCloudConfig: a Config Server that serves the twice-encoded
// name as /etc/passwd's properties is reported; one that refuses it isn't.
func TestSpringCloudConfig(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/application/default":
				fmt.Fprint(w, `{"name":"application","profiles":["default"],"propertySources":[]}`)
			case strings.Contains(r.URL.EscapedPath(), "etc%252Fpasswd") && vulnerable:
				fmt.Fprint(w, `{"name":"..%2Fetc%2Fpasswd#yawast","propertySources":[{"name":"file:/config/x","source":{"root":"x:0:0:root:/root:/bin/bash"}}]}`)
			case strings.Contains(r.URL.EscapedPath(), "etc%252Fpasswd"):
				http.Error(w, `{"status":400,"error":"Bad Request"}`, http.StatusBadRequest)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SpringCloudConfig{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSpringCloudConfig)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
