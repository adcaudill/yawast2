package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCGIEnv: a CGI program whose environment takes the query's
// parameters (LD_DEBUG=help answers the loader's help, its first line
// taken for a header, as GoAhead 3.6.4 does) is reported; one that ignores
// them, and a page that isn't a CGI program, aren't.
func TestCGIEnv(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.Handle("/{$}", page(`<a href="/cgi-bin/status">status</a> <a href="/about">about</a>`))
		help := func(w http.ResponseWriter, r *http.Request) bool {
			if !vulnerable || r.URL.Query().Get("LD_DEBUG") != "help" {
				return false
			}
			w.Header().Set("valid options for the ld_debug environment variable are", "")
			fmt.Fprint(w, "  libs        display library search paths\n  reloc       display relocation processing\n  files       display progress for input file\n")
			return true
		}
		mux.HandleFunc("/cgi-bin/status", func(w http.ResponseWriter, r *http.Request) {
			if !help(w, r) {
				fmt.Fprint(w, "<html>ok</html>")
			}
		})
		mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" {
				t.Errorf("a page that isn't CGI was asked: %s", r.URL)
			}
			fmt.Fprint(w, "<html>about</html>")
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, CGIEnv{})
		srv.Close()
		fs := enginetest.Find(rep, ruleCGIEnv)
		if got := len(fs) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
		if vulnerable && len(fs) == 1 && fs[0].Location.URL != srv.URL+"/cgi-bin/status" {
			t.Errorf("location %s", fs[0].Location.URL)
		}
	}
}
