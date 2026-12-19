package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestWordPressLoginizer: Loginizer 1.6.3 is reported (tentative) from its
// readme, 1.6.4 isn't, nor a site without the plugin; wp-login.php is never
// posted to.
func TestWordPressLoginizer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version string
		want    bool
	}{{"1.6.3", true}, {"1.6.4", false}, {"", false}} {
		var posts int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost:
				posts++
			case r.URL.Path == "/wp-content/plugins/loginizer/readme.txt" && tt.version != "":
				fmt.Fprintf(w, "=== Loginizer ===\nStable tag: %s\n", tt.version)
				return
			case r.URL.Path == "/wp-content/plugins/loginizer/readme.txt":
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/twenty/style.css"></head></html>`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressLoginizer{})
		srv.Close()
		found := enginetest.Find(rep, ruleWPLoginizer)
		if (len(found) == 1) != tt.want || posts > 0 || (tt.want && found[0].Confidence != finding.ConfidenceTentative) {
			t.Errorf("%+v: %v, %d posts", tt, found, posts)
		}
	}
}
