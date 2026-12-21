package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestHFS: HFS 3.2.0 is reported (firm); 3.2.1, HFS 2 and other servers
// aren't.
func TestHFS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		server string
		want   bool
	}{{"HFS 3.2.0 2026-12-20T12:24:49.000Z", true}, {"HFS 3.0.1", true}, {"HFS 3.2.1 2026-12-20", false}, {"HFS 2.3m", false}, {"nginx", false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", c.server)
			fmt.Fprint(w, "<html>HFS</html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, HFS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleHFSSession)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.server, got)
		}
	}
}
