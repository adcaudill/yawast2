package ssrf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/ssrf"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestHeaderSSRF: a site whose analytics fetch the Referer is found
// certain by it; a WAF that looks up X-Forwarded-For hosts is firm; the
// other headers, ignored, find nothing.
func TestHeaderSSRF(t *testing.T) {
	t.Parallel()
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Referer"); v != "" {
			oobSrv.HitAll(v, "dns", "192.0.2.50")
			oobSrv.HitAll(v, "http", "192.0.2.50:53000")
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			oobSrv.HitAll(v, "dns", "192.0.2.51")
		}
		fmt.Fprint(w, "<html><head><title>Blog</title></head><body>Hello</body></html>")
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, ssrf.Check{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.RuleID+" "+f.Location.ParameterIn+" "+f.Location.Parameter+" "+f.Confidence.String())
	}
	sort.Strings(got)
	want := "inject.ssrf header Referer certain|inject.ssrf header X-Forwarded-For firm"
	if strings.Join(got, "|") != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
