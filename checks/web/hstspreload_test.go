package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestHSTSPreload(t *testing.T) {
	for _, c := range []struct {
		status string
		report bool
	}{{"preloaded", false}, {"unknown", true}} {
		var asked string
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = r.URL.Query().Get("domain")
			_, _ = w.Write([]byte(`{"name":"example.com","status":"` + c.status + `"}`))
		}))
		old := hstsPreloadAPI
		hstsPreloadAPI = api.URL + "/?domain="
		rep := enginetest.Run(t, "https://www.example.com/", engine.Safe, HSTSPreload{})
		hstsPreloadAPI = old
		api.Close()
		obs := enginetest.Observations(rep, "hsts.preload")
		if asked != "example.com" || len(obs) != 1 || obs[0].Value != c.status {
			t.Errorf("asked %q: %+v", asked, obs)
		}
		if got := len(enginetest.Find(rep, ruleHSTSNotPreloaded)) == 1; got != c.report {
			t.Errorf("%s: reported %v", c.status, got)
		}
	}
}
