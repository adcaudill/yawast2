package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func run(t *testing.T, h http.Handler, c engine.Check) *finding.Report {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20}, c)
}

func keys(rep *finding.Report) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, f := range rep.Findings {
		out[f.RuleID] = f.Evidence.Data
	}
	return out
}

func aspnetSite(debugOK, anyVerbOK bool, verbs *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			verbs.Add(1)
			if (r.Method == "DEBUG" && debugOK && r.Header.Get("Command") == "stop-debug") || anyVerbOK {
				fmt.Fprint(w, "OK")
				return
			}
			http.Error(w, "Not Implemented", http.StatusNotImplemented)
			return
		}
		switch p := r.URL.Path; {
		case p == "/":
			w.Header().Set("X-AspNet-Version", "4.0.30319")
			fmt.Fprint(w, `<html><a href="/default.aspx">home</a></html>`)
		case p == "/default.aspx":
			fmt.Fprint(w, `<html><input type="hidden" name="__VIEWSTATE" value="x"></html>`)
		case strings.HasSuffix(p, ".rem"):
			http.Error(w, "System.Runtime.Remoting.RemotingException: Requested Service not found", 500)
		case strings.HasSuffix(p, ".aspx"):
			http.Error(w, "<h1>Server Error in '/' Application.</h1> System.Web.HttpException: not found", 404)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestASPNet(t *testing.T) {
	var verbs atomic.Int32
	got := keys(run(t, aspnetSite(true, false, &verbs), ASPNet{}))
	if _, ok := got[ruleASPNetDebug]; !ok {
		t.Error("DEBUG not reported")
	}
	if d := got[ruleASPNetHandlers]; d["handlers"] != "aspx, rem" {
		t.Errorf("handlers = %v", d)
	}

	// A server that answers every verb with "OK" is not debugging.
	if got := keys(run(t, aspnetSite(false, true, &verbs), ASPNet{})); got[ruleASPNetDebug] != nil {
		t.Error("DEBUG reported on a server that accepts any verb")
	}

	// Not ASP.NET: no probes at all.
	verbs.Store(0)
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			verbs.Add(1)
		}
		fmt.Fprint(w, "<html>hello</html>")
	})
	if rep := run(t, plain, ASPNet{}); len(rep.Findings) != 0 || verbs.Load() != 0 {
		t.Errorf("non-ASP.NET site: %v, %d probes", enginetest.RuleIDs(rep), verbs.Load())
	}
}

func TestTelerik(t *testing.T) {
	site := func(enabled bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, `<html><script src="/Telerik.Web.UI.WebResource.axd?_TSM_HiddenField_=x&amp;compress=1"></script></html>`)
			case r.URL.Path == "/Telerik.Web.UI.WebResource.axd" && r.URL.RawQuery == "type=rau" && enabled:
				fmt.Fprint(w, `{ "message" : "RadAsyncUpload handler is registered succesfully, however, it may not be accessed directly." }`) //nolint:misspell // Telerik's own text
			default:
				http.NotFound(w, r)
			}
		})
	}
	if got := keys(run(t, site(true), Telerik{})); got[ruleTelerikRAU] == nil {
		t.Error("RadAsyncUpload not reported")
	}
	if rep := run(t, site(false), Telerik{}); len(rep.Findings) != 0 {
		t.Errorf("disabled handler: %v", enginetest.RuleIDs(rep))
	}
}

func TestRails(t *testing.T) {
	site := func(rails bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rails {
				w.Header().Set("X-Runtime", "0.012")
			}
			if r.Header.Get("Accept") == railsAccept {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n")
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><a href="/posts">posts</a></html>`)
		})
	}
	got := keys(run(t, site(true), Rails{}))
	if d := got[ruleRails5418]; d["file"] != "/etc/passwd" {
		t.Errorf("CVE-2019-5418 not reported: %v", got)
	}
	if rep := run(t, site(false), Rails{}); len(rep.Findings) != 0 {
		t.Errorf("non-Rails site probed: %v", enginetest.RuleIDs(rep))
	}
}

func TestWordPress(t *testing.T) {
	var wpRequests atomic.Int32
	site := func(wp bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "wp-json") || strings.Contains(r.URL.Path, "/plugins/") {
				wpRequests.Add(1)
			}
			if wp && r.URL.Path == "/blog/" && r.URL.Query().Get("author") != "" {
				// Author 1 redirects to the archive (pretty permalinks);
				// author 2's archive shows with plain ones.
				switch r.URL.Query().Get("author") {
				case "1":
					http.Redirect(w, r, "/blog/author/admin/", http.StatusMovedPermanently)
				case "2":
					fmt.Fprint(w, `<html><body class="archive author author-jane author-2 wp-embed-responsive"></body></html>`)
				default:
					http.NotFound(w, r)
				}
				return
			}
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				if wp {
					fmt.Fprint(w, `<html><link rel="stylesheet" href="/blog/wp-content/themes/t/style.css"></html>`)
				} else {
					fmt.Fprint(w, `<html>hello</html>`)
				}
			case "/blog/wp-json/wp/v2/users":
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `[{"id":2,"name":"Jane Editor","slug":"jane"},{"id":1,"name":"Site Admin","slug":"admin"}]`)
			case "/blog/wp-content/plugins/hello.php":
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<br /><b>Fatal error</b>:  Uncaught Error: Call to undefined function add_action() in <b>/var/www/html/blog/wp-content/plugins/hello.php</b> on line <b>69</b>`)
			default:
				http.NotFound(w, r)
			}
		})
	}
	rep := run(t, site(true), WordPress{})
	got := keys(rep)
	byTechnique := map[string]map[string]string{}
	for _, f := range enginetest.Find(rep, ruleWPUsers) {
		byTechnique[f.Evidence.Data["technique"]] = f.Evidence.Data
	}
	if d := byTechnique["REST API"]; d["users"] != "1:admin (Site Admin), 2:jane (Jane Editor)" || d["count"] != "2" {
		t.Errorf("REST API users = %v", d)
	}
	if d := byTechnique["author archives"]; d["users"] != "1:admin, 2:jane" {
		t.Errorf("author archive users = %v", d)
	}
	if d := got[ruleWPPath]; d["path"] != "/var/www/html/blog/wp-content/plugins/hello.php" {
		t.Errorf("path disclosure = %v", d)
	}
	wpRequests.Store(0)
	if rep := run(t, site(false), WordPress{}); len(rep.Findings) != 0 || wpRequests.Load() != 0 {
		t.Errorf("non-WordPress site: %v, %d WordPress requests", enginetest.RuleIDs(rep), wpRequests.Load())
	}
}

// TestWPPHPError: PHP's errors name the file with html_errors on and off
// (the official Docker image), for warnings as well as fatal errors.
func TestWPPHPError(t *testing.T) {
	for body, want := range map[string]string{
		`<br /><b>Fatal error</b>:  Uncaught Error: Call to undefined function add_action() in <b>/var/www/html/wp-content/plugins/hello.php</b> on line <b>69</b>`:  "/var/www/html/wp-content/plugins/hello.php",
		"\nFatal error: Uncaught Error: Call to undefined function apply_filters() in /var/www/html/wp-content/plugins/redirection/redirection.php:22\nStack trace:": "/var/www/html/wp-content/plugins/redirection/redirection.php",
		"\nWarning: Undefined global variable $wp_version in /srv/wp/wp-content/plugins/x/x.php on line 27\n":                                                        "/srv/wp/wp-content/plugins/x/x.php",
		`<b>Warning</b>:  Undefined variable in <b>C:\inetpub\wwwroot\wp-content\plugins\x\x.php</b> on line <b>3</b>`:                                               `C:\inetpub\wwwroot\wp-content\plugins\x\x.php`,
		"No direct access.":                         "",
		"<p>Fatal error: none of your business</p>": "",
	} {
		got := ""
		if m := wpPHPError.FindStringSubmatch(body); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", body, got, want)
		}
	}
}
