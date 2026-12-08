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

// TestVersionNotApplicable: a site showing an Apache httpd release the
// traversal CVEs don't affect gets no traversal probes; one showing an
// affected release does, and so does --stack off.
func TestVersionNotApplicable(t *testing.T) {
	for _, tt := range []struct {
		server   string
		settings engine.Settings
		probed   bool
	}{
		{"Apache/2.4.58 (Ubuntu)", engine.Settings{}, false},
		{"Apache/2.4.49 (Unix)", engine.Settings{}, true},
		{"Apache/2.4", engine.Settings{}, true}, // ServerTokens Minor: could be 2.4.49
		{"Apache/2.4.58 (Ubuntu)", engine.Settings{Stack: "off"}, true},
	} {
		var probes atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", tt.server)
			if strings.Contains(r.URL.RawPath+r.URL.Path, "%2e") || strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.Path, "/icons/") ||
				strings.Contains(r.URL.Path, "/cgi-bin/") {
				probes.Add(1)
			}
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "<html><body>home</body></html>")
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, tt.settings, recon.Root{}, apps.ApacheTraversal{})
		srv.Close()
		if (probes.Load() > 0) != tt.probed {
			t.Errorf("%s %+v: %d probes", tt.server, tt.settings, probes.Load())
		}
		if !tt.probed {
			for _, c := range rep.Checks {
				if c.ID == "apps.apache.traversal" && !strings.Contains(c.Reason,
					"not applicable: affects Apache HTTP Server 2.4.49 - 2.4.50, and the target's is 2.4.58 (Server: Apache/2.4.58)") {
					t.Errorf("reason %q", c.Reason)
				}
			}
		}
	}
}

// TestEvidenceNeeded: a check that needs evidence of its server doesn't
// run on a site that shows nothing of it; it does when the site shows it,
// and with --stack off.
func TestEvidenceNeeded(t *testing.T) {
	for _, tt := range []struct {
		server   string
		settings engine.Settings
		ran      bool
	}{
		{"", engine.Settings{}, false},
		{"Apache", engine.Settings{}, true},
		{"", engine.Settings{Stack: "off"}, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.server != "" {
				w.Header().Set("Server", tt.server)
			}
			fmt.Fprint(w, "<html><body>home</body></html>")
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, tt.settings, recon.Root{}, apps.ApacheTraversal{})
		srv.Close()
		for _, c := range rep.Checks {
			if c.ID != "apps.apache.traversal" {
				continue
			}
			skipped := strings.HasPrefix(c.Reason, "not applicable: needs server apache, and nothing the scan collected shows it")
			if skipped == tt.ran {
				t.Errorf("%q %+v: %s %q", tt.server, tt.settings, c.Status, c.Reason)
			}
		}
	}
}
