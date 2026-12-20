package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestMetabaseReset: a Metabase 0.62.7 that takes a reset's extra user-id
// key is reported; 0.62.9, which refuses the key, isn't; 0.57, before the
// flaw, isn't asked.
func TestMetabaseReset(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		tag    string
		strict bool
		want   bool
	}{{"v0.62.7", false, true}, {"v0.62.9", true, false}, {"v0.57.3", false, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/session/properties":
				fmt.Fprintf(w, `{"version":{"tag":%q}}`, c.tag)
			case "/api/session/reset_password":
				if c.tag == "v0.57.3" {
					t.Errorf("a release before the flaw was asked")
				}
				b, _ := io.ReadAll(r.Body)
				if c.strict && strings.Contains(string(b), `"user-id"`) {
					http.Error(w, `{"specific-errors":{"user-id":["disallowed key, received: 1"]}}`, http.StatusBadRequest)
					return
				}
				http.Error(w, `{"errors":{"password":"Invalid reset token"}}`, http.StatusBadRequest)
			default:
				fmt.Fprint(w, "<html>Metabase</html>")
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, MetabaseReset{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleMetabaseReset)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.tag, got)
		}
	}
}
