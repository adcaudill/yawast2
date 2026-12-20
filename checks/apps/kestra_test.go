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

// TestKestra: a Kestra whose filter lets /configs paths through (the flow
// API answers 404 without credentials) is reported; one asking for
// credentials there isn't; one whose API needs none at all isn't.
func TestKestra(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name           string
		auth, bypassed bool
		want           bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"no auth", false, false, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/configs" {
				fmt.Fprint(w, `{"version":"1.3.20","edition":"OSS"}`)
				return
			}
			if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
				fmt.Fprint(w, "<html>Kestra</html>")
				return
			}
			if c.auth && (!c.bypassed || !strings.HasSuffix(r.URL.Path, "/configs")) {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/api/v1/main/flows/search" {
				fmt.Fprint(w, `{"results":[],"total":0}`)
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Kestra{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleKestraAuth)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
