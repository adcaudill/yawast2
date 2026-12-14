package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestText4Shell: a Java app interpolating q with Commons Text 1.9 fetches
// the URL lookup's host (certain); 1.10 doesn't; without Java shown, or
// without a session, nothing is sent.
func TestText4Shell(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		java, vuln   bool
		wantFindings int
	}{
		{"commons-text 1.9", true, true, 1},
		{"commons-text 1.10", true, false, 0},
		{"no Java shown", false, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			oobSrv := oobtest.New()
			defer oobSrv.Close()
			var lookups atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.java {
					w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly")
				}
				q := r.URL.Query().Get("q")
				if strings.HasPrefix(q, "${url:UTF-8:http://") {
					lookups.Add(1)
					if c.vuln {
						oobSrv.HitAll(q, "dns", "192.0.2.62")
						oobSrv.HitAll(q, "http", "192.0.2.62:40000")
					}
				}
				fmt.Fprint(w, `<html><body><a href="/search?q=shoes">Search</a></body></html>`)
			}))
			defer srv.Close()
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond},
				recon.Root{}, discovery.Crawl{MaxPages: 20}, Text4Shell{})
			fs := enginetest.Find(rep, ruleText4Shell)
			if len(fs) != c.wantFindings {
				t.Fatalf("%+v", fs)
			}
			if len(fs) == 1 && (fs[0].Confidence != finding.ConfidenceCertain || fs[0].Location.Parameter != "q") {
				t.Errorf("%+v", fs[0])
			}
			if !c.java && lookups.Load() != 0 {
				t.Errorf("sent %d lookups where nothing shows Java", lookups.Load())
			}
		})
	}
}
