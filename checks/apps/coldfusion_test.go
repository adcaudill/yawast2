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

// TestColdFusion: a CFC that includes the file _variables name as a class
// is reported; one that answers ColdFusion's error isn't.
func TestColdFusion(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == coldFusionCFC && r.URL.Query().Get("_cfclient") == "true" {
				_ = r.ParseForm()
				if vulnerable && strings.Contains(r.PostForm.Get("_variables"), "etc/passwd") {
					fmt.Fprint(w, testPasswd)
					return
				}
				http.Error(w, "Error Occurred While Processing Request", http.StatusInternalServerError)
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, ColdFusion{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleColdFusionInclude)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
