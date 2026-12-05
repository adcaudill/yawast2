package apps_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/apps"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestTomcatNotApplicableOnPHP: an identified PHP site gets no Tomcat
// console guesses; --stack off sends them.
func TestTomcatNotApplicableOnPHP(t *testing.T) {
	var managerHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.57 (Debian)")
		w.Header().Set("X-Powered-By", "PHP/8.2.7")
		if strings.Contains(r.URL.Path, "manager") {
			managerHits.Add(1)
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, apps.TomcatManagerPassword{})
	if managerHits.Load() != 0 {
		t.Errorf("Tomcat consoles probed on a PHP site: %d requests", managerHits.Load())
	}
	found := false
	for _, c := range rep.Checks {
		if c.ID == "apps.tomcat.manager-password" {
			found = strings.HasPrefix(c.Reason, "not applicable: needs language java")
		}
	}
	if !found {
		t.Errorf("checks: %+v", rep.Checks)
	}

	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Stack: "off"}, recon.Root{}, apps.TomcatManagerPassword{})
	if managerHits.Load() == 0 {
		t.Error("--stack off must probe the consoles")
	}
}
