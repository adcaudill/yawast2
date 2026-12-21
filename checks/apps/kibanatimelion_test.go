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

// TestKibanaTimelion: Kibana 6.5.4 with Timelion answering is reported;
// 6.6.1 and 5.6.15 aren't asked; no __proto__ is ever sent.
func TestKibanaTimelion(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		version string
		want    bool
	}{{"6.5.4", true}, {"6.6.1", false}, {"5.6.15", false}, {"5.6.14", true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				w.Header().Set("kbn-name", "kibana")
				fmt.Fprintf(w, `{"name":"kibana","version":{"number":%q}}`, c.version)
			case "/api/timelion/run":
				b, _ := io.ReadAll(r.Body)
				if strings.Contains(string(b), "__proto__") {
					t.Errorf("%s: __proto__ sent", c.version)
				}
				if r.Header.Get("kbn-xsrf") == "" {
					http.Error(w, "missing kbn-xsrf", http.StatusBadRequest)
					return
				}
				fmt.Fprint(w, `{"sheet":[{"list":[]}],"stats":{}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, KibanaTimelion{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleKibanaTimelion)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.version, got)
		}
	}
}
