package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestJoomlaJCE: a site whose JCE answers cpanel.feed without credentials
// is reported; one redirecting it (invalid token) isn't.
func TestJoomlaJCE(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if r.URL.Path == "/index.php" && q.Get("option") == "com_jce" && q.Get("task") == "cpanel.feed" {
				if !vulnerable {
					http.Redirect(w, r, "/index.php", http.StatusSeeOther)
					return
				}
				fmt.Fprint(w, `{"feeds":[{"link":"https://example.test/news","title":"News"}]}`)
				return
			}
			fmt.Fprint(w, "<html>Joomla</html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, JoomlaJCE{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleJoomlaJCE)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
