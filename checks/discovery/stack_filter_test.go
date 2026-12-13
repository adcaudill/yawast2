package discovery_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// aspnetSite is an identified ASP.NET site that records the paths
// requested.
func aspnetSite(t *testing.T) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), paths...) }
}

func allNotes(rep *finding.Report) string {
	var out []string
	for _, c := range rep.Checks {
		out = append(out, c.Notes...)
	}
	return strings.Join(out, "\n")
}

func countSuffix(paths []string, suffix string) int {
	n := 0
	for _, p := range paths {
		if strings.HasSuffix(p, suffix) {
			n++
		}
	}
	return n
}

func TestWordlistByStack(t *testing.T) {
	t.Parallel()
	words := []string{"admin.php", "config.php", "login.aspx", "old.asp", "index.cfm", "readme.html", "backup"}
	for _, c := range []struct {
		stack   string
		phpSent bool
	}{{"", false}, {"off", true}} {
		srv, requested := aspnetSite(t)
		settings := engine.Settings{FileWordlist: words, Stack: c.stack}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, discovery.Wordlist{})
		paths := requested()
		if got := countSuffix(paths, "/admin.php") + countSuffix(paths, "/config.php") + countSuffix(paths, "/index.cfm"); (got > 0) != c.phpSent {
			t.Errorf("stack %q: PHP/CFML names requested: %d (%v)", c.stack, got, paths)
		}
		if countSuffix(paths, "/login.aspx") != 1 || countSuffix(paths, "/old.asp") != 1 || countSuffix(paths, "/readme.html") != 1 {
			t.Errorf("stack %q: ASP.NET and neutral names must be requested: %v", c.stack, paths)
		}
		if note := allNotes(rep); !c.phpSent && !strings.Contains(note, "skipped 3 file names") {
			t.Errorf("notes: %s", note)
		}
	}
}

func TestKnownPathsByStack(t *testing.T) {
	t.Parallel()
	srv, requested := aspnetSite(t)
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	paths := requested()
	if n := countSuffix(paths, "/phpinfo.php"); n != 0 {
		t.Errorf("phpinfo probed on ASP.NET: %v", paths)
	}
	if countSuffix(paths, "/trace.axd") != 1 || countSuffix(paths, "/.git/config") != 1 {
		t.Errorf("ASP.NET and stack-neutral paths must be probed: %v", paths)
	}
	if note := allNotes(rep); !strings.Contains(note, "known paths that cannot apply") || !strings.Contains(note, "php:") {
		t.Errorf("notes: %s", note)
	}
}
