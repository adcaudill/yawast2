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

// hugegraphAuthSite is HugeGraph with authentication on; defaultSecret
// accepts the default-secret token.
func hugegraphAuthSite(defaultSecret bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			fmt.Fprint(w, `{"versions":{"version":"v1","core":"1.3.0","gremlin":"3.5.1"}}`)
		case "/graphs":
			if defaultSecret && strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") == hugegraphToken() {
				fmt.Fprint(w, `{"graphs":["hugegraph"]}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"Authentication credentials are required"}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestHugeGraphJWT(t *testing.T) {
	t.Parallel()
	for _, defaultSecret := range []bool{true, false} {
		srv := httptest.NewServer(hugegraphAuthSite(defaultSecret))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, HugeGraphJWT{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleHugeGraphJWT
		if got != defaultSecret {
			t.Errorf("default secret %v: %v", defaultSecret, rep.Findings)
		}
	}
}
