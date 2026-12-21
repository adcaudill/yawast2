package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestDrupalREST: a Drupal whose REST unserializes a link field's options
// (the FnStream calls phpinfo) on a PATCH is reported; one that refuses
// the request first isn't; a site that isn't Drupal isn't asked.
func TestDrupalREST(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                 string
		drupal, unserializes bool
	}{{"vulnerable", true, true}, {"fixed", true, false}, {"not drupal", false, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.drupal {
				w.Header().Set("X-Generator", "Drupal 8 (https://www.drupal.org)")
			}
			if r.URL.Query().Get("_format") != "hal_json" {
				fmt.Fprint(w, "<html>site</html>")
				return
			}
			if !c.drupal {
				t.Errorf("%s: a site that isn't Drupal was asked", c.name)
			}
			b, _ := io.ReadAll(r.Body)
			// Only PATCH is enabled on this site: POST is 405.
			if r.Method != http.MethodPatch || r.URL.Path != "/node/1" {
				http.Error(w, `{"message":"No route found"}`, http.StatusMethodNotAllowed)
				return
			}
			if c.unserializes && strings.Contains(string(b), `GuzzleHttp\\Psr7\\FnStream`) && strings.Contains(string(b), `phpinfo`) {
				fmt.Fprint(w, `<h1 class="p">PHP Version 7.2.15</h1>`)
			}
			http.Error(w, `{"message":"Access denied"}`, http.StatusForbidden)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DrupalREST{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDrupalREST)) == 1; got != (c.drupal && c.unserializes) {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
