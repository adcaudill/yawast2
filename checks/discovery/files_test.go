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
		if strings.HasSuffix(f.RuleID, ".missing") {
			continue // site-level security headers are not this test's subject
		}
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

func TestErrorPageVersionAndEach(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	mux.HandleFunc("/readme.html", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<h1>WordPress<br/> Version 6.1</h1>")
	})
	mux.HandleFunc("/license.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "WordPress - Web publishing software")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(404)
		fmt.Fprint(w, "<hr><center>nginx/1.18.0 (Ubuntu)</center>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	var versionFiles, errVersion int
	for _, f := range rep.Findings {
		switch f.RuleID {
		case "http.files.version-file":
			versionFiles++
		case "http.errors.version-disclosure":
			errVersion++
			if f.Evidence.Highlight != "nginx/1.18.0 (Ubuntu)" || f.Location.URL != srv.URL+"/" {
				t.Errorf("error version: %q at %s", f.Evidence.Highlight, f.Location.URL)
			}
		default:
			t.Errorf("unexpected %s", f.RuleID)
		}
	}
	if versionFiles != 2 || errVersion != 1 {
		t.Errorf("version files %d (want 2), error version %d (want 1)", versionFiles, errVersion)
	}
}

func TestAppProbes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	// Tomcat 7+: the Manager asks for credentials; the Host Manager refuses
	// remote access (403), which is not an exposure.
	mux.HandleFunc("/manager/html", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `<h1>401 Unauthorized</h1><p>... please examine the file <tt>conf/tomcat-users.xml</tt> ...</p>`)
	})
	mux.HandleFunc("/host-manager/html", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<h1>403 Access Denied</h1><p>... examine the file <tt>conf/tomcat-users.xml</tt> ...</p>`)
	})
	mux.HandleFunc("/secure/Dashboard.jspa", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<meta name="application-name" content="JIRA" data-name="jira" data-version="8.20.10">
<meta name="ajs-version-number" content="8.20.10"> <meta name="ajs-build-number" content="820010">`)
	})
	mux.HandleFunc("/secure/Signup!default.jspa", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<title>Sign up for Jira - Example</title>`)
	})
	mux.HandleFunc("/struts2-showcase/showcase.action", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<title>Struts2 Showcase</title>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	want := []string{"app.tomcat.manager /manager/html", "app.jira.detected /secure/Dashboard.jspa",
		"app.jira.signup /secure/Signup!default.jspa", "app.struts.sample /struts2-showcase/showcase.action"}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings: %v", got)
	}
	if d := got["app.jira.detected /secure/Dashboard.jspa"]; d["version"] != "8.20.10" || d["build"] != "820010" {
		t.Errorf("jira data = %v", d)
	}
}
