package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const tomcat404 = `<html><body><h1>HTTP Status 404 – Not Found</h1><h3>Apache Tomcat/9.0.31</h3></body></html>`

var jspReverse = regexp.MustCompile(`new StringBuilder\("([A-Za-z]+)"\)\.reverse\(\)`)

// tomcatSite simulates a Tomcat whose DefaultServlet stores PUT bodies:
// writable says whether PUT works, executes whether .jsp files run (or are
// served as text), and suffix is the PUT variant it accepts.
func tomcatSite(tomcat, writable, executes bool, suffix string, puts *atomic.Int32) http.Handler {
	var mu sync.Mutex
	files := map[string]string{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts.Add(1)
			if !writable || !strings.HasSuffix(r.URL.Path, ".jsp"+suffix) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			b := new(strings.Builder)
			_, _ = fmt.Fprint(b, readAll(r))
			mu.Lock()
			files[strings.TrimSuffix(r.URL.Path, suffix)] = b.String()
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			return
		}
		mu.Lock()
		src, ok := files[r.URL.Path]
		mu.Unlock()
		switch {
		case ok && executes:
			m := jspReverse.FindStringSubmatch(src)
			fmt.Fprint(w, reverse(m[1]))
		case ok:
			fmt.Fprint(w, src)
		case r.URL.Path == "/" && tomcat:
			fmt.Fprint(w, `<html><a href="/app/list.jsp">list</a></html>`)
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><a href="/app/list.html">list</a></html>`)
		case r.URL.Path == "/app/list.jsp" || r.URL.Path == "/app/list.html":
			fmt.Fprint(w, `<html>list</html>`)
		case tomcat:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, tomcat404)
		default:
			http.NotFound(w, r)
		}
	})
}

func readAll(r *http.Request) string {
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String()
		}
	}
}

func runAt(t *testing.T, h http.Handler, level engine.Intrusiveness, c engine.Check) *finding.Report {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return enginetest.Run(t, srv.URL+"/", level, recon.Root{}, crawl(), c)
}

func TestTomcatPUT(t *testing.T) {
	var puts atomic.Int32
	rep := runAt(t, tomcatSite(true, true, true, "/", &puts), engine.Intrusive, TomcatPUT{})
	f := enginetest.Find(rep, ruleTomcatPUT)
	if len(f) != 1 || f[0].Evidence.Data["variant"] != "trailing slash (CVE-2017-12617)" ||
		!strings.HasSuffix(f[0].Location.URL, ".jsp/") {
		t.Fatalf("findings: %+v", f)
	}
	// Windows variants are tried too.
	rep = runAt(t, tomcatSite(true, true, true, "::$DATA", &puts), engine.Intrusive, TomcatPUT{})
	if f := enginetest.Find(rep, ruleTomcatPUT); len(f) != 1 || f[0].Evidence.Data["variant"] != "NTFS ::$DATA stream (CVE-2017-12615)" {
		t.Errorf("::$DATA variant: %+v", f)
	}

	for name, h := range map[string]http.Handler{
		"read-only":              tomcatSite(true, false, true, "/", &puts),
		"stored but not run":     tomcatSite(true, true, false, "/", &puts), // the JSP source is served back
		"not Tomcat (no probes)": tomcatSite(false, true, true, "/", &puts),
	} {
		puts.Store(0)
		rep := runAt(t, h, engine.Intrusive, TomcatPUT{})
		if len(rep.Findings) != 0 {
			t.Errorf("%s: %v", name, enginetest.RuleIDs(rep))
		}
		if name == "not Tomcat (no probes)" && puts.Load() != 0 {
			t.Errorf("%s: %d PUT requests", name, puts.Load())
		}
	}
}

func TestTomcatCGI(t *testing.T) {
	site := func(tomcat, vulnerable bool, cgi *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/cgi-bin/"):
				cgi.Add(1)
				if r.URL.Path != "/app/cgi-bin/hello.bat" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, "Hello from CGI\r\n")
				if vulnerable && strings.HasPrefix(r.URL.RawQuery, "&ver") {
					fmt.Fprint(w, "\r\nMicrosoft Windows [Version 10.0.17763.1]\r\n")
				}
			case r.URL.Path == "/":
				fmt.Fprint(w, `<html><a href="/app/list.jsp">list</a></html>`)
			case r.URL.Path == "/app/list.jsp" && tomcat:
				fmt.Fprint(w, "<html>list</html>")
			default:
				http.NotFound(w, r)
			}
		})
	}
	var cgi atomic.Int32
	rep := runAt(t, site(true, true, &cgi), engine.Safe, TomcatCGI{})
	if f := enginetest.Find(rep, ruleTomcatCGI); len(f) != 1 || f[0].Evidence.Data["script"] != "/app/cgi-bin/hello.bat" {
		t.Fatalf("findings: %+v", f)
	}
	if rep := runAt(t, site(true, false, &cgi), engine.Safe, TomcatCGI{}); len(rep.Findings) != 0 {
		t.Errorf("patched: %v", enginetest.RuleIDs(rep))
	}
	cgi.Store(0)
	if rep := runAt(t, site(false, true, &cgi), engine.Safe, TomcatCGI{}); len(rep.Findings) != 0 || cgi.Load() != 0 {
		t.Errorf("not Tomcat: %v, %d CGI requests", enginetest.RuleIDs(rep), cgi.Load())
	}
}

func TestPHPFPM(t *testing.T) {
	// crashes: whether a newline in PATH_INFO at QSL 1765-1775 crashes the
	// worker; overloaded: every long request fails (not the bug).
	site := func(nginx, crashes, overloaded bool, probes *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if nginx {
				w.Header().Set("Server", "nginx/1.16.1")
			}
			w.Header().Set("X-Powered-By", "PHP/7.3.10")
			if !strings.HasPrefix(r.URL.Path, "/index.php") {
				fmt.Fprint(w, `<html><a href="/index.php">home</a></html>`)
				return
			}
			if r.URL.Path != "/index.php" {
				probes.Add(1)
			}
			qsl := len(r.URL.RawQuery)
			if (overloaded && qsl > 1700) || (crashes && strings.Contains(r.URL.Path, "\n") && qsl >= 1765 && qsl <= 1775) {
				http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, "<html>forum</html>")
		})
	}
	var probes atomic.Int32
	rep := runAt(t, site(true, true, false, &probes), engine.Intrusive, PHPFPM{})
	if f := enginetest.Find(rep, rulePHPFPM); len(f) != 1 || f[0].Evidence.Data["qsl"] != "1765" {
		t.Fatalf("findings: %+v", f)
	}
	for name, h := range map[string]http.Handler{
		"patched":    site(true, false, false, &probes),
		"overloaded": site(true, false, true, &probes),
		"not nginx":  site(false, true, false, &probes),
	} {
		probes.Store(0)
		rep := runAt(t, h, engine.Intrusive, PHPFPM{})
		if len(rep.Findings) != 0 {
			t.Errorf("%s: %v", name, enginetest.RuleIDs(rep))
		}
		if name == "not nginx" && probes.Load() != 0 {
			t.Errorf("%s: %d probes", name, probes.Load())
		}
	}
}

func crawl() engine.Check { return discovery.Crawl{MaxPages: 20} }

// fpmScript serves a PHP-FPM script at script that crashes on a newline in
// PATH_INFO at QSL 1765-1775; other paths link to linked.
func fpmScript(nginx bool, script, linked string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if nginx {
			w.Header().Set("Server", "nginx/1.16.1")
		}
		w.Header().Set("X-Powered-By", "PHP/7.3.10")
		switch {
		case strings.HasPrefix(r.URL.Path, script):
			qsl := len(r.URL.RawQuery)
			if strings.Contains(r.URL.Path, "\n") && qsl >= 1765 && qsl <= 1775 {
				http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, "<html>app</html>")
		case r.URL.Path == "/" || r.URL.Path == linked:
			fmt.Fprintf(w, `<html><a href="%s">app</a></html>`, linked)
		default:
			http.NotFound(w, r)
		}
	})
}

// TestPHPFPMDirectoryIndex: a front controller behind clean URLs, where only
// the directory is linked.
func TestPHPFPMDirectoryIndex(t *testing.T) {
	rep := runAt(t, fpmScript(true, "/forum/index.php", "/forum/"), engine.Intrusive, PHPFPM{})
	if f := enginetest.Find(rep, rulePHPFPM); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/forum/index.php") {
		t.Errorf("findings: %+v", f)
	}
}

// TestPHPFPMConfiguredPage: --php-page names a script the crawl cannot see,
// on a site that does not show nginx.
func TestPHPFPMConfiguredPage(t *testing.T) {
	srv := httptest.NewServer(fpmScript(false, "/app/run.php", "/about"))
	t.Cleanup(srv.Close)
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{PHPPage: "/app/run.php"}, recon.Root{}, crawl(), PHPFPM{})
	if f := enginetest.Find(rep, rulePHPFPM); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/app/run.php") {
		t.Errorf("findings: %+v", f)
	}
	// Without it, the site shows no nginx: nothing is probed.
	if rep := runAt(t, fpmScript(false, "/app/run.php", "/about"), engine.Intrusive, PHPFPM{}); len(rep.Findings) != 0 {
		t.Errorf("unconfigured: %v", enginetest.RuleIDs(rep))
	}
}

// TestTomcatPUTCleanup: a file stored but not run as a JSP is deleted.
func TestTomcatPUTCleanup(t *testing.T) {
	var mu sync.Mutex
	files := map[string]bool{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut:
			files[strings.TrimSuffix(r.URL.Path, "/")] = true
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete:
			delete(files, strings.TrimSuffix(r.URL.Path, "/"))
			w.WriteHeader(http.StatusNoContent)
		case files[r.URL.Path]:
			fmt.Fprint(w, "<% source %>")
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><a href="/app/list.jsp">list</a></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, tomcat404)
		}
	})
	rep := runAt(t, h, engine.Intrusive, TomcatPUT{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(files) != 0 {
		t.Errorf("files left on the server: %v", files)
	}
}

// TestTomcatErrorPageSignal: Tomcat's default error page shows Tomcat even
// when it doesn't name it (showServerInfo off, behind a proxy).
func TestTomcatErrorPageSignal(t *testing.T) {
	page := `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title><style type="text/css">body {font-family:Tahoma,Arial,sans-serif;} h1, h2, h3, b {color:white;background-color:#525D76;}</style></head><body><h1>HTTP Status 404 – Not Found</h1></body></html>`
	if !tomcatErrorPage.MatchString(page) {
		t.Error("Tomcat's error page not recognized")
	}
	if tomcatErrorPage.MatchString(`<title>HTTP Status 404 - Not Found</title><style>body{}</style>`) {
		t.Error("another server's page recognized")
	}
}
