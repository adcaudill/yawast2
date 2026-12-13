package ssrf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/ssrf"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func point(t *testing.T, base, path, name, value string) inject.Point {
	u, err := url.Parse(base + path)
	if err != nil {
		t.Fatal(err)
	}
	return inject.Point{Method: "GET", URL: u, Name: name, Value: value, Location: inject.LocQuery}
}

// TestBlindSSRF: an input whose URL the server fetches is certain, one
// whose host it only resolves is firm, and an input that holds no URL or
// host isn't sent a payload.
func TestBlindSSRF(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	var toName atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/fetch":
			if strings.HasPrefix(q.Get("url"), "http://") {
				oobSrv.HitAll(q.Get("url"), "dns", "192.0.2.1")
				oobSrv.HitAll(q.Get("url"), "http", "192.0.2.1")
			}
		case "/check":
			oobSrv.HitAll(q.Get("site"), "dns", "192.0.2.1")
		case "/hello":
			if oobSrv.HitAll(q.Get("name"), "dns", "192.0.2.1") > 0 {
				toName.Add(1)
			}
		}
		fmt.Fprint(w, "thanks")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "/fetch", "url", "http://example.com/"),
		point(t, srv.URL, "/check", "site", "example.com"),
		point(t, srv.URL, "/hello", "name", "Bob"),
	}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, seed, ssrf.Check{})
	got := map[string]finding.Confidence{}
	for _, f := range enginetest.Find(rep, "inject.ssrf") {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)[:6]] = f.Confidence
		if f.Evidence.Request == nil || f.Evidence.Data["technique"] != "out-of-band" {
			t.Errorf("evidence: %+v", f.Evidence)
		}
	}
	if got["/fetch"] != finding.ConfidenceCertain || got["/check"] != finding.ConfidenceFirm || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
	if toName.Load() != 0 {
		t.Error("sent a payload to an input that holds no URL")
	}
	if rep.Stats.OOB == nil || rep.Stats.OOB.Matched != 3 { // /check: the URL and the bare host
		t.Errorf("stats: %+v", rep.Stats.OOB)
	}
}

// TestNoSession: without --oob, no out-of-band host is sent (only the
// in-band URLs: the target's pages, file: URLs, metadata, a closed port).
func TestNoSession(t *testing.T) {
	var oobSent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("url")
		if v != "" && !strings.HasPrefix(v, "http://127.") && !strings.HasPrefix(v, "http://localhost") && !strings.HasPrefix(v, "file:") &&
			!strings.HasPrefix(v, "http://169.254.") && !strings.HasPrefix(v, "http://100.100.") && !strings.Contains(v, ".invalid/") &&
			v != "http://example.com/" && !strings.Contains(v, "://0") && !strings.Contains(v, "://[::1]") && !strings.Contains(v, "://2130706433") &&
			!strings.HasPrefix(v, "http://"+r.Host) && v != "http://example.com/" && !strings.Contains(v, "://0x") &&
			!strings.Contains(v, "://0251.") && !strings.Contains(v, "://[::ffff:") && !strings.Contains(v, "://2852039166") {
			oobSent.Add(1)
		}
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{point(t, srv.URL, "/fetch", "url", "http://example.com/")}}
	enginetest.Run(t, srv.URL+"/", engine.Safe, seed, ssrf.Check{})
	if oobSent.Load() != 0 {
		t.Errorf("%d out-of-band payloads without a session", oobSent.Load())
	}
}
