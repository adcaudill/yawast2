package discovery_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestPHPInfoCrawled(t *testing.T) {
	t.Parallel()
	info, err := os.ReadFile("../../internal/phpinfo/testdata/php8.html")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	serveInfo := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(info) }
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/tools/">Tools</a> <a href="/blog/upgrade">Blog</a>`)
	})
	mux.HandleFunc("/tools/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/tools/diag-report.php">Server diagnostics</a>`)
	})
	mux.HandleFunc("/tools/diag-report.php", serveInfo) // an unusual name: found because it is crawled
	mux.HandleFunc("/old/info.php", serveInfo)          // named like one: requested though the crawl stops early
	mux.HandleFunc("/phpinfo.php", serveInfo)           // the well-known path (discovery.files)
	mux.HandleFunc("/blog/upgrade", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>We upgraded to PHP Version 8.3</h1><a href="/old/info.php">the old test page</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Crawl order: /, /tools/, /blog/upgrade, /tools/diag-report.php; the
	// budget (4) stops before /old/info.php, which is only linked.
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 4, MaxDepth: 2},
		discovery.Files{}, discovery.PHPInfo{})
	got := map[string]map[string]string{}
	for _, f := range enginetest.Find(rep, "http.files.phpinfo") {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	for _, p := range []string{"/tools/diag-report.php", "/old/info.php", "/phpinfo.php"} {
		d, ok := got[p]
		if !ok {
			t.Errorf("%s not reported (got %v)", p, got)
			continue
		}
		if d["php_version"] != "8.2.12" || d["env_secrets"] != "DB_PASSWORD, STRIPE_API_KEY" || d["document_root"] != "/var/www/html/public" {
			t.Errorf("%s details: %v", p, d)
		}
	}
	if len(got) != 3 {
		t.Errorf("findings: %v", got)
	}
}
