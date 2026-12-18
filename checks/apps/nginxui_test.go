package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// nginxUISite is Nginx UI; vulnerable sends the backup without credentials.
func nginxUISite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/backup" {
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", "attachment; filename=backup.zip")
			w.Header().Set("X-Backup-Security", "c2VjcmV0LWtleQ==:aXY=")
			fmt.Fprint(w, "PK\x03\x04secret-archive")
			return
		}
		fmt.Fprint(w, "<html><title>Nginx UI</title></html>")
	})
}

func TestNginxUIBackup(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(nginxUISite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, NginxUIBackup{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleNginxUIBackup
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
		if got {
			if s := fmt.Sprintf("%+v", rep.Findings[0].Evidence); strings.Contains(s, "c2VjcmV0LWtleQ") || strings.Contains(s, "secret-archive") {
				t.Errorf("the key or the archive was kept: %s", s)
			}
		}
	}
}
