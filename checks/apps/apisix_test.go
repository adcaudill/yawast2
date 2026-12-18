package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
