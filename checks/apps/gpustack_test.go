package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGPUStack: a GPUStack that answers /v2/users/me as its administrator
// for X-GPUStack-Real-IP: 127.0.0.1 is reported; one that refuses it
// isn't; one that answers without credentials anyway isn't.
func TestGPUStack(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		open, spoofed bool
		want          bool
	}{{"vulnerable", false, true, true}, {"fixed", false, false, false}, {"open", true, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v2/users/me" {
				fmt.Fprint(w, "<html>GPUStack</html>")
				return
			}
			if c.open || (c.spoofed && r.Header.Get("X-GPUStack-Real-IP") == "127.0.0.1") {
				fmt.Fprint(w, `{"username":"admin","is_admin":true,"is_active":true}`)
				return
			}
			http.Error(w, `{"code":401,"message":"Invalid authentication credentials"}`, http.StatusUnauthorized)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GPUStack{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGPUStackAuth)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
