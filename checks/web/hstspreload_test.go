package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestHSTSPreload(t *testing.T) {
	var asked string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query().Get("domain")
		_, _ = w.Write([]byte(`{"name":"example.com","status":"preloaded"}`))
	}))
	defer api.Close()
	old := hstsPreloadAPI
	hstsPreloadAPI = api.URL + "/?domain="
	defer func() { hstsPreloadAPI = old }()
	rep := enginetest.Run(t, "https://www.example.com/", engine.Safe, HSTSPreload{})
	obs := enginetest.Observations(rep, "hsts.preload")
	if asked != "example.com" || len(obs) != 1 || obs[0].Value != "preloaded" {
		t.Errorf("asked %q: %+v", asked, obs)
	}
}
