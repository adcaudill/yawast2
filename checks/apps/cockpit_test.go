package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCockpit: a reset route that calls $func's function (var_dump's
// output) is reported; one that refuses it isn't.
func TestCockpit(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, "/auth/login", http.StatusFound)
			case "/auth/login":
				fmt.Fprint(w, `<html><title>Authenticate Please!</title><script src="/assets/app/js/cockpit.js"></script></html>`)
			case "/auth/requestreset":
				b, _ := io.ReadAll(r.Body)
				if strings.Contains(string(b), `"$func":"var_dump"`) {
					if vulnerable {
						fmt.Fprint(w, `string(5) "admin"`+"\n"+`{"error":"User does not exist"}`)
						return
					}
					fmt.Fprint(w, `{"error":"Function should be callable"}`)
					return
				}
				fmt.Fprint(w, `{"error":"User does not exist"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, Cockpit{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCockpitFunc)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
