package discovery_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestFiles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	mux.HandleFunc("/info.php", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		fmt.Fprint(w, "<html><head><title>phpinfo()</title></head><body>PHP Version 7.4.3</body></html>")
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ref: refs/heads/main\n") })
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "[core]\n\tbare = false\n") })
	// An HTML page at /.env (e.g. a framework route) is not an env file.
	mux.HandleFunc("/.env", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>\nAPP_NAME=shown in docs\n</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{}, web.Headers{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID] = strings.TrimPrefix(f.Location.URL, srv.URL)
	}
	want := map[string]string{
		"http.files.phpinfo":                   "/info.php",
		"http.files.git":                       "/.git/config", // one finding per rule
		"http.headers.x-powered-by.disclosure": "/info.php",    // discovered pages are analyzed
	}
	for rule, path := range want {
		if got[rule] != path {
			t.Errorf("%s at %q, want %q", rule, got[rule], path)
		}
	}
	for rule, path := range got {
		if _, ok := want[rule]; !ok {
			t.Errorf("false positive: %s at %s", rule, path)
		}
	}
}

// A site that answers every path with the same 200 page, which happens to
// mention a PHP version, must not produce findings.
func TestFilesSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>Page %s not found. Powered by PHP Version 8.1</html>", r.URL.Path) //nolint:gosec // test fixture
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	for _, f := range rep.Findings {
		t.Errorf("false positive on soft-404 site: %s at %s", f.RuleID, f.Location.URL)
	}
}
