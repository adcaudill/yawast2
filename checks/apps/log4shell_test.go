package apps_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/apps"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestLog4Shell: a server that logs X-Api-Version through vulnerable Log4j
// looks the host up and connects (LDAP): certain, naming the header.
// Patched (no lookups), nothing comes; without a session, nothing is sent.
func TestLog4Shell(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if v := r.Header.Get("X-Api-Version"); vulnerable && strings.HasPrefix(v, "${jndi:ldap://") {
				oobSrv.HitAll(v, "dns", "192.0.2.30")
				oobSrv.HitAll(v, "ldap", "192.0.2.30:41234")
			}
			fmt.Fprint(w, "Hello, world!")
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
			engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, apps.Log4Shell{})
		fs := enginetest.Find(rep, "app.log4j.cve-2021-44228")
		if vulnerable && (len(fs) != 1 || fs[0].Confidence != finding.ConfidenceCertain || fs[0].Location.Parameter != "X-Api-Version") {
			t.Errorf("vulnerable: %+v", fs)
		}
		if !vulnerable && len(fs) != 0 {
			t.Errorf("patched: %+v", fs)
		}
		srv.Close()
		oobSrv.Close()
	}

	var jndi atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, vs := range r.Header {
			if strings.Contains(strings.Join(vs, ""), "${jndi:") {
				jndi.Add(1)
			}
		}
	}))
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Safe, apps.Log4Shell{})
	if jndi.Load() != 0 {
		t.Error("sent lookups without a session")
	}
}
