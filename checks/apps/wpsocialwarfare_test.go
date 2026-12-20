package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestWordPressSocialWarfare: Social Warfare 3.5.2 is reported firm from
// its readme, certain when swp_url's host is looked up (--oob); 3.5.3
// isn't reported, nor asked.
func TestWordPressSocialWarfare(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		version  string
		oob      bool
		want     finding.Confidence
		reported bool
	}{{"3.5.2", false, finding.ConfidenceFirm, true}, {"3.5.2", true, finding.ConfidenceCertain, true}, {"3.5.3", true, 0, false}} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/wp-content/plugins/social-warfare/readme.txt":
				fmt.Fprintf(w, "=== Social Warfare ===\nStable tag: %s\n", c.version)
			case "/wp-admin/admin-post.php":
				if c.version == "3.5.3" {
					t.Errorf("a fixed release was asked")
				}
				if r.URL.Query().Get("swp_debug") == "load_options" && strings.HasPrefix(r.URL.Query().Get("swp_url"), "http://") {
					oobSrv.HitAll(r.URL.Query().Get("swp_url"), "http", "192.0.2.70:41000")
				}
				http.Error(w, "No changes made.", http.StatusInternalServerError)
			default:
				fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css"></head></html>`)
			}
		}))
		settings := engine.Settings{}
		if c.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, WordPressSocialWarfare{})
		srv.Close()
		oobSrv.Close()
		fs := enginetest.Find(rep, ruleWPSocialWarfare)
		if (len(fs) == 1) != c.reported {
			t.Errorf("%+v: %v", c, rep.Findings)
			continue
		}
		if c.reported && fs[0].Confidence != c.want {
			t.Errorf("%+v: confidence %v", c, fs[0].Confidence)
		}
	}
}
