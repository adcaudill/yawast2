package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// phpCGISite serves /index.php, and its highlighted source for ?-s when
// it's PHP-CGI before the fix.
func phpCGISite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/5.4.1")
		if vulnerable && r.URL.RawQuery == "-s" {
			fmt.Fprint(w, `<code><span style="color: #000000">`+"\n"+`<span style="color: #0000BB">&lt;?php<br />$visitor</span></span></code>`)
			return
		}
		fmt.Fprint(w, "<html><h1>Welcome, guest</h1></html>")
	})
}

func TestPHPCGI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(phpCGISite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/index.php", engine.Safe, recon.Root{}, PHPCGI{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			got = got || f.RuleID == rulePHPCGIArgs
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
