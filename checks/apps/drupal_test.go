package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// drupalSite is Drupal 8 whose registration AJAX renders the request's
// #post_render sprintf (vulnerable) or strips "#" keys.
func drupalSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Generator", "Drupal 8 (https://www.drupal.org)")
		if r.URL.Path == "/user/register" && r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			f, _ := url.ParseQuery(string(b))
			data := `<span class="ajax-new-content"></span>`
			if vulnerable && f.Get("mail[#post_render][]") == "sprintf" {
				data = fmt.Sprintf(f.Get("mail[#markup]"), "Array") // PHP's sprintf, with the element's array
			}
			fmt.Fprintf(w, `[{"command":"insert","data":%q}]`, data)
			return
		}
		fmt.Fprint(w, "<html>Drupal</html>")
	})
}

func TestDrupalgeddon2(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(drupalSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Drupalgeddon2{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleDrupalgeddon2
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
