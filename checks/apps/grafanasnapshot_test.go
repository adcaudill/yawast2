package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGrafanaSnapshot: a Grafana answering the snapshot route's literal
// placeholder with a snapshot (and a random key with none) is reported;
// one answering neither, or any key alike, isn't.
func TestGrafanaSnapshot(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		literal, any_ bool
		want          bool
	}{{"vulnerable", true, false, true}, {"fixed", false, false, false}, {"any key", true, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				http.Redirect(w, r, "/login", http.StatusFound)
			case r.URL.Path == "/login":
				fmt.Fprint(w, `<html><head><title>Grafana</title></head><body><script>window.grafanaBootData = {};</script></body></html>`)
			case r.URL.Path == "/api/snapshots/:key" && c.literal, len(r.URL.Path) > 15 && r.URL.Path[:15] == "/api/snapshots/" && c.any_:
				fmt.Fprint(w, `{"meta":{"isSnapshot":true,"type":"snapshot"},"dashboard":{"title":"ops"}}`)
			case r.URL.Path == "/api/snapshots-delete/:deleteKey":
				t.Errorf("%s: the delete route was asked", c.name)
			default:
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"message":"Failed to get dashboard snapshot"}`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, GrafanaSnapshot{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGrafanaSnapshot)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
