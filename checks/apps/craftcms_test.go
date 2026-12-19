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

// TestCraftCMS: a conditions/render that builds the FnStream behavior
// (phpcredits printed) is reported; one that refuses the config isn't.
func TestCraftCMS(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "Craft CMS")
			if r.Method != http.MethodPost {
				fmt.Fprint(w, "<html><body>Lab</body></html>")
				return
			}
			_ = r.ParseForm()
			if !vulnerable {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			if strings.Contains(r.PostForm.Get("config"), "phpcredits") {
				fmt.Fprint(w, "<h1>PHP Credits</h1>")
			}
			fmt.Fprint(w, "<title>Internal Server Error</title>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CraftCMS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCraftConditions)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
