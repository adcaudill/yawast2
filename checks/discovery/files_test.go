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
	t.Parallel()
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
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>Page %s not found. Powered by PHP Version 8.1</html>", r.URL.Path)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	for _, f := range rep.Findings {
		t.Errorf("false positive on soft-404 site: %s at %s", f.RuleID, f.Location.URL)
	}
}

func TestErrorPageVersionAndEach(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	mux.HandleFunc("/examples/servlets/servlet/SessionExample", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><title>Sessions Example</title></head><body><h3>Sessions Example</h3></body></html>`)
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
		"app.jira.signup /secure/Signup!default.jspa", "app.struts.sample /struts2-showcase/showcase.action",
		"app.tomcat.examples /examples/servlets/servlet/SessionExample"}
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

func TestCredentialAndDebugProbes(t *testing.T) {
	t.Parallel()
	text := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, body)
		}
	}
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, body)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	mux.HandleFunc("/.htpasswd", text("admin:$apr1$Jx8lTGqA$1o6mUJ4QxkxX7mXgVKxAx/\n"))
	mux.HandleFunc("/.git-credentials", text("https://deploy:ghp_abcdef0123456789@github.com\n"))
	mux.HandleFunc("/.aws/credentials", text("[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = x\n"))
	mux.HandleFunc("/.vscode/sftp.json", text(`{"host": "example.com", "username": "deploy", "password": "hunter2"}`))
	mux.HandleFunc("/.ssh/id_rsa", text("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"))
	// An HTML page that mentions a token is not an .npmrc.
	mux.HandleFunc("/.npmrc", page("<html><p>Set _authToken=... in your .npmrc</p></html>"))
	mux.HandleFunc("/console", page(`<title>Console // Werkzeug Debugger</title>
<script>var CONSOLE_MODE = true, EVALEX = true, EVALEX_TRUSTED = false, SECRET = "x";</script>`))
	mux.HandleFunc("/actuator", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
		fmt.Fprint(w, `{"_links":{"self":{"href":"http://x/actuator"},"health":{"href":"http://x/actuator/health"},"heapdump":{"href":"http://x/actuator/heapdump"}}}`)
	})
	mux.HandleFunc("/_profiler/", page(`<html><head><title>Symfony Profiler</title></head></html>`))
	mux.HandleFunc("/_ignition/health-check", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"can_execute_commands":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	want := []string{
		"http.files.credentials /.htpasswd", "http.files.credentials /.git-credentials",
		"http.files.credentials /.aws/credentials", "http.files.credentials /.vscode/sftp.json",
		"http.files.credentials /.ssh/id_rsa", "app.werkzeug.console /console", "app.spring.actuator /actuator",
		"app.symfony.profiler /_profiler/", "app.laravel.ignition /_ignition/health-check",
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings: %v", got)
	}
	if d := got["app.werkzeug.console /console"]; d["evalex_trusted"] != "false" {
		t.Errorf("werkzeug data = %v", d)
	}
}

func TestAPIDescription(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	// An HTML page at /openapi.json (a client-side route) is not a specification.
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><script>var spec = {"openapi": "3.0.1"}</script></html>`)
	})
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"openapi":"3.0.1","info":{"title":"Orders API","version":"v1"},"paths":{}}`)
	})
	mux.HandleFunc("/swagger-ui/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><title>Swagger UI</title></head></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	f := enginetest.Find(rep, "http.files.api-description")
	if len(f) != 1 || !strings.HasSuffix(f[0].Location.URL, "/v3/api-docs") ||
		f[0].Evidence.Data["title"] != "Orders API" || f[0].Evidence.Data["spec_version"] != "3.0.1" {
		t.Errorf("findings: %+v", f)
	}
}

func TestAdminConsoles(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	mux.HandleFunc("/adminer.php", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<title>Login - Adminer</title><a href="https://www.adminer.org/">Adminer</a> <span class="version">4.8.1</span>`)
	})
	mux.HandleFunc("/script", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><title>Script Console [Jenkins]</title></head></html>`)
	})
	mux.HandleFunc("/solr/admin/info/system", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"solr_home":"/var/solr/data","lucene":{"solr-spec-version":"8.11.2"}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Files{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data
	}
	if d := got["app.admin-panel /adminer.php"]; d["product"] != "Adminer" || d["version"] != "4.8.1" {
		t.Errorf("adminer: %v", d)
	}
	if _, ok := got["app.jenkins.script-console /script"]; !ok {
		t.Errorf("jenkins: %v", got)
	}
	if d := got["app.solr.admin-unauthenticated /solr/admin/info/system"]; d["version"] != "8.11.2" {
		t.Errorf("solr: %v", d)
	}
	if len(got) != 3 {
		t.Errorf("findings: %v", got)
	}
}

func TestSwaggerUIToSpec(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/docs/">API docs</a>`) })
	mux.HandleFunc("/docs/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><div id="swagger-ui"></div><script src="./swagger-initializer.js"></script></html>`)
	})
	mux.HandleFunc("/docs/swagger-initializer.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `window.ui = SwaggerUIBundle({ url: "/internal/spec.json", dom_id: '#swagger-ui' });`)
	})
	mux.HandleFunc("/internal/spec.json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"openapi":"3.0.0","info":{"title":"Internal"},"paths":{"/items":{"get":{"parameters":[{"name":"q","in":"query"}]}}}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, discovery.OpenAPI{})
	obs := enginetest.Observations(rep, "openapi")
	if len(obs) != 1 || obs[0].Value != "Internal" || obs[0].Data["points"] != "1" {
		t.Errorf("observations: %+v", obs)
	}
}
