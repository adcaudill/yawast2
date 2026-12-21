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

// TestWordPressFileManager: a WordPress whose File Manager connector lists
// its directory without a login is reported; one where the connector isn't
// served isn't.
func TestWordPressFileManager(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php" && vulnerable &&
				r.Method == http.MethodPost {
				_ = r.ParseForm()
				if r.PostForm.Get("cmd") == "open" {
					fmt.Fprint(w, `{"cwd":{"mime":"directory","read":1,"write":1,"hash":"l1_Lw","name":"files"},"files":[]}`)
					return
				}
			}
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css"></head></html>`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressFileManager{})
		srv.Close()
		fs := enginetest.Find(rep, ruleWPFileManager)
		if got := len(fs) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
		if vulnerable && len(fs) == 1 && fs[0].Evidence.Data["writable"] != "yes" {
			t.Errorf("writable %q", fs[0].Evidence.Data["writable"])
		}
	}
}
