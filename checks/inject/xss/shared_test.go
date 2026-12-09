package xss_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/ssi"
	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestProbeShared: the checks that use the character probe send it once
// per point between them.
func TestProbeShared(t *testing.T) {
	var mu sync.Mutex
	probes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "<yx") { // the probe: '<' then its first marker
			mu.Lock()
			probes++
			mu.Unlock()
		}
		fmt.Fprint(w, "<p>"+strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)+"</p>") //nolint:gosec // a test server that reflects, by design
	}))
	defer srv.Close()
	u := srv.URL
	pts := []inject.Point{{Method: "GET", URL: mustParse(t, u+"/?q=x"), Name: "q", Value: "x", Location: inject.LocQuery}}
	enginetest.Run(t, u+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, xss.Check{}, ssti.Check{}, ssi.Check{})
	mu.Lock()
	defer mu.Unlock()
	if probes != 1 {
		t.Errorf("%d probes, want 1", probes)
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
