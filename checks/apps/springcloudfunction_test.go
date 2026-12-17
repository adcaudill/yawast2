package apps_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/apps"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestSpringCloudFunction: a router that evaluates type references in the
// routing expression (3.2.2) looks the callback host up; the fixed one
// (restricted context) doesn't. (Go's server canonicalizes header names;
// the lab checks the exact name Spring Cloud Function needs.)
func TestSpringCloudFunction(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/functionRouter" {
				http.NotFound(w, r)
				return
			}
			expr := r.Header.Get("spring.cloud.function.routing-expression")
			if vulnerable && strings.HasPrefix(expr, "T(java.net.InetAddress).getByName('") {
				oobSrv.HitAll(expr, "dns", "192.0.2.40")
			}
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"path":"/functionRouter","status":500,"error":"Internal Server Error"}`)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
			engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, apps.SpringCloudFunction{})
		fs := enginetest.Find(rep, "app.spring-cloud-function.cve-2022-22963")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %+v", vulnerable, fs)
		}
		srv.Close()
		oobSrv.Close()
	}
}
