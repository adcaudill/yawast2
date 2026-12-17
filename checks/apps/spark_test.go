package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var sparkSleep = regexp.MustCompile("^`sleep (\\d+)`$")

// sparkSite is a Spark master's UI: with ACLs on, a doAs user is refused,
// and (vulnerable) a backticked sleep runs in the shell, in tenths of the
// seconds asked so the test is quick.
func sparkSite(version string, acls, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if doAs := r.URL.Query().Get("doAs"); doAs != "" && acls {
			if m := sparkSleep.FindStringSubmatch(doAs); m != nil && vulnerable {
				n, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(n) * 100 * time.Millisecond)
			}
			http.Error(w, "<h2>HTTP ERROR 403 User "+doAs+" is not authorized to access this page.</h2>", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `<html><title>Spark Master at spark://x:7077</title><img src="/static/spark-logo-77x50px-hd.png" />`+
			`<span class="version" style="margin-right: 15px;">%s</span></html>`, version)
	})
}

func TestSpark(t *testing.T) {
	old := sparkDelays
	sparkDelays = []int{2, 3} // seconds the check waits for; the site sleeps tenths
	t.Cleanup(func() { sparkDelays = old })
	for _, tt := range []struct {
		version          string
		acls, vulnerable bool
		level            engine.Intrusiveness
		want             string
	}{
		{"3.2.1", true, true, engine.Safe, "firm"},
		{"3.2.1", false, true, engine.Safe, ""},
		{"3.2.2", true, false, engine.Safe, ""},
	} {
		srv := httptest.NewServer(sparkSite(tt.version, tt.acls, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", tt.level, recon.Root{}, Spark{})
		srv.Close()
		got := ""
		for _, f := range rep.Findings {
			if f.RuleID == ruleSparkDoAs {
				got = f.Confidence.String()
			}
		}
		if got != tt.want {
			t.Errorf("%s ACLs %v vulnerable %v: %q, want %q", tt.version, tt.acls, tt.vulnerable, got, tt.want)
		}
	}
}
