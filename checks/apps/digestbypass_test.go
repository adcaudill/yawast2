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

// digestSite asks for Digest credentials; broken accepts a header naming
// admin and nothing else.
func digestSite(broken bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if broken && strings.TrimSpace(auth) == "Digest username=admin" {
			fmt.Fprint(w, "<html>device settings</html>")
			return
		}
		w.Header().Set("WWW-Authenticate", `Digest realm="example.com", qop="auth", nonce="abc", algorithm="MD5"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
}

func TestDigestBypass(t *testing.T) {
	t.Parallel()
	for _, broken := range []bool{true, false} {
		srv := httptest.NewServer(digestSite(broken))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DigestBypass{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleDigestBypass
		if got != broken {
			t.Errorf("broken %v: %v", broken, rep.Findings)
		}
	}
}
