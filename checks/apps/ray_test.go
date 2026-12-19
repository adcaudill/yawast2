package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const testPasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" //nolint:gosec // a sample /etc/passwd, no credential

// TestRay: a log API that serves ../../etc/passwd (after the stream's
// status byte) is reported, and a Jobs API that lists jobs without
// credentials; ones that refuse aren't.
func TestRay(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, "<html><head><title>Ray Dashboard</title></head></html>")
			case "/nodes":
				fmt.Fprint(w, `{"result":true,"data":{"summary":[{"raylet":{"nodeManagerAddress":"10.0.0.5"}}]}}`)
			case "/api/jobs/":
				if vulnerable {
					fmt.Fprint(w, `[{"job_id":"01000000","status":"SUCCEEDED"}]`)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			case "/api/v0/logs/file":
				q := r.URL.Query()
				if vulnerable && q.Get("node_ip") == "10.0.0.5" && strings.HasSuffix(q.Get("filename"), "etc/passwd") {
					fmt.Fprint(w, "1"+testPasswd)
					return
				}
				fmt.Fprint(w, "0Closing HTTP stream due to internal server error.")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Ray{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleRayLogs)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
		if got := len(enginetest.Find(rep, ruleRayJobs)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: jobs reported %v", vulnerable, got)
		}
	}
}
