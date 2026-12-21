package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// apisixSite is APISIX's Admin API, taking key.
func apisixSite(key string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "APISIX/2.11.0")
		if r.URL.Path != "/apisix/admin/routes" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-API-KEY") != key {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error_msg":"failed to check token"}`)
			return
		}
		fmt.Fprint(w, `{"action":"get","count":0,"node":{"key":"\/apisix\/routes","dir":true}}`)
	})
}

func TestAPISIX(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{"edd1c9f034335f136f87ad84b625c8f1": true, "lab-custom-key": false} {
		srv := httptest.NewServer(apisixSite(key))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, APISIX{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleAPISIXKey
		if got != want {
			t.Errorf("key %s: %v", key, rep.Findings)
		}
	}
}

// TestAPISIXBatch: where the Admin API refuses the address, a
// batch-requests plugin that passes X-Real-IP: 127.0.0.1 on (here every
// third try, as APISIX's own header sometimes wins) is reported; one that
// doesn't serve the plugin (2.12.1) isn't.
func TestAPISIXBatch(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		tries := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "openresty")
			switch {
			case r.URL.Path == "/apisix/admin/routes":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "<html><center><h1>403 Forbidden</h1></center><hr><center>openresty</center></html>")
			case r.URL.Path == "/apisix/batch-requests" && vulnerable:
				body, _ := io.ReadAll(r.Body)
				status, answer := http.StatusForbidden, "<html>403 Forbidden</html>"
				if strings.Contains(string(body), `"X-Real-IP":"127.0.0.1"`) {
					mu.Lock()
					tries++
					if tries%3 == 0 {
						status, answer = http.StatusOK, `{"count":0,"action":"get","node":{"dir":true}}`
					}
					mu.Unlock()
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{"status": status, "body": answer}})
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error_msg":"404 Route Not Found"}`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, APISIX{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleAPISIXBatch)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
