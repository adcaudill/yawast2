package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSolrReplication: a core whose handler records the leader it was
// given and a failed fetch is reported; one that refuses it isn't.
func TestSolrReplication(t *testing.T) { //nolint:paralleltest // shortens solrFetchWait
	old := solrFetchWait
	solrFetchWait = 10 * time.Millisecond
	defer func() { solrFetchWait = old }()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		leader := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/solr/admin/cores":
				fmt.Fprint(w, `{"responseHeader":{"status":0},"status":{"demo":{"name":"demo"}}}`)
			case r.URL.Path == "/solr/demo/replication" && r.URL.Query().Get("command") == "fetchindex":
				if vulnerable {
					mu.Lock()
					leader = r.URL.Query().Get("masterUrl")
					mu.Unlock()
				}
				fmt.Fprint(w, `{"responseHeader":{"status":0},"status":"OK"}`)
			case r.URL.Path == "/solr/demo/replication":
				mu.Lock()
				defer mu.Unlock()
				slave := map[string]any{}
				if leader != "" {
					slave = map[string]any{"masterUrl": leader, "timesFailed": 1, "ERROR": "invalid_leader"}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"details": map[string]any{"isMaster": true, "slave": slave}})
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, SolrReplication{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSolrReplication)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
