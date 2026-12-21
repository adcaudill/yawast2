package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCactiAgent: a release before 1.2.23 whose agent answers with
// X-Forwarded-For: 127.0.0.1 is reported; 1.2.23 isn't, though it
// answers too.
func TestCactiAgent(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]bool{"1.2.22": true, "1.2.23": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/include/cacti_version":
				fmt.Fprint(w, version)
			case "/remote_agent.php":
				if r.Header.Get("X-Forwarded-For") != "127.0.0.1" {
					fmt.Fprint(w, "FATAL: You are not authorized to use this service")
					return
				}
				fmt.Fprint(w, "[]")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, CactiAgent{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCactiAgent)) == 1; got != want {
			t.Errorf("%s: reported %v", version, got)
		}
	}
}
