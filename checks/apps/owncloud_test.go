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

// owncloudSite is ownCloud at version; vulnerable serves the phpinfo page.
func owncloudSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/status.php":
			fmt.Fprintf(w, `{"installed":true,"versionstring":%q,"productname":"ownCloud"}`, version)
		case r.URL.Path == owncloudPhpinfo && vulnerable:
			fmt.Fprint(w, `<title>PHP 7.4 - phpinfo()</title><tr><td class="e">OWNCLOUD_ADMIN_PASSWORD </td><td class="v">s3cret-admin </td></tr>`)
		default:
			http.Redirect(w, r, "/login", http.StatusFound)
		}
	})
}

func TestOwnCloudGraphAPI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"10.12.1", true, true}, {"10.12.1", false, false}, {"10.13.4", true, false}} {
		srv := httptest.NewServer(owncloudSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, OwnCloudGraphAPI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleOwnCloudPhpinfo
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
		if got && strings.Contains(fmt.Sprintf("%+v", rep.Findings[0].Evidence), "s3cret-admin") {
			t.Errorf("a secret was kept in the evidence")
		}
	}
}
