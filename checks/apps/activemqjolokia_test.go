package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestActiveMQJolokia: a broker whose Jolokia (behind admin:admin) adds the
// vm:// connector is reported, and the connector removed; one refusing
// the URI isn't; one that already has a connector named NC is left
// alone.
func TestActiveMQJolokia(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name              string
		accepts, existing bool
		want              bool
	}{{"vulnerable", true, false, true}, {"fixed", false, false, false}, {"existing NC", true, true, false}} {
		var mu sync.Mutex
		connectors := map[string]bool{}
		if c.existing {
			connectors["NC"] = true
		}
		added := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.URL.Path == "/admin/" || r.URL.Path == "/" {
				fmt.Fprint(w, "<html><title>Apache ActiveMQ</title></html>")
				return
			}
			if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "admin" {
				w.Header().Set("WWW-Authenticate", `basic realm="ActiveMQRealm"`)
				http.Error(w, "", http.StatusUnauthorized)
				return
			}
			switch {
			case r.URL.Path == "/api/jolokia/version":
				fmt.Fprint(w, `{"request":{"type":"version"},"value":{"agent":"2.0.2"},"status":200}`)
			case strings.HasPrefix(r.URL.Path, "/api/jolokia/search/") && strings.Contains(r.URL.Path, "networkConnectorName=NC"):
				var v []string
				if connectors["NC"] {
					v = []string{"org.apache.activemq:type=Broker,brokerName=localhost,connector=networkConnectors,networkConnectorName=NC"}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"value": append([]string{}, v...), "status": 200})
			case strings.HasPrefix(r.URL.Path, "/api/jolokia/search/"):
				fmt.Fprint(w, `{"value":["org.apache.activemq:type=Broker,brokerName=localhost"],"status":200}`)
			case r.URL.Path == "/api/jolokia/" && r.Method == http.MethodPost:
				var req struct {
					Operation string   `json:"operation"`
					Arguments []string `json:"arguments"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				switch {
				case strings.HasPrefix(req.Operation, "addNetworkConnector") && c.accepts && strings.Contains(req.Arguments[0], "vm://"):
					added = true
					connectors["NC"] = true
					fmt.Fprint(w, `{"value":"NC","status":200}`)
				case strings.HasPrefix(req.Operation, "addNetworkConnector"):
					added = true
					fmt.Fprint(w, `{"error_type":"java.lang.IllegalArgumentException","error":"VM scheme is not allowed","status":500}`)
				case strings.HasPrefix(req.Operation, "removeNetworkConnector"):
					delete(connectors, req.Arguments[0])
					fmt.Fprint(w, `{"value":true,"status":200}`)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, ActiveMQJolokia{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleActiveMQJolokia)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
		if c.existing && added {
			t.Errorf("%s: a connector was added beside an existing NC", c.name)
		}
		if !c.existing && len(connectors) != 0 {
			t.Errorf("%s: connectors left %v", c.name, connectors)
		}
	}
}
