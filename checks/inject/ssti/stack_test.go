package ssti_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestNoELOnPHP: an identified PHP site gets no expression language
// payloads; --stack off sends them.
func TestNoELOnPHP(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.7")
		if r.URL.Path == "/search" {
			sent.Add(1)
		}
		fmt.Fprint(w, "<html><body>results</body></html>")
	}))
	defer srv.Close()
	pts := inject.FromURL(mustURL(t, srv.URL+"/search?q=x"), "test")
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
	php := sent.Swap(0)
	if !strings.Contains(fmt.Sprint(rep.Checks), "skipped expression language payloads") {
		t.Errorf("no note: %+v", rep.Checks)
	}
	enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Stack: "off"}, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
	if all := sent.Load(); all <= php {
		t.Errorf("--stack off sent %d requests, the PHP site %d: no expression language payloads were skipped", all, php)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
