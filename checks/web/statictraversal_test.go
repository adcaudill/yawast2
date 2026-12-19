package web_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// staticSite serves /static/ from /srv/static; vulnerable decodes the path
// after checking it for "..", so ..%2f climbs out.
func staticSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.EscapedPath()
		switch {
		case raw == "/":
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/static/app.css"></head></html>`)
		case strings.HasPrefix(raw, "/static/"):
			if strings.Contains(raw, "../") {
				http.NotFound(w, r)
				return
			}
			dec, _ := url.PathUnescape(strings.TrimPrefix(raw, "/static/"))
			if !vulnerable {
				dec = strings.TrimPrefix(path.Clean("/"+dec), "/")
				if strings.HasPrefix(dec, "..") {
					http.NotFound(w, r)
					return
				}
			}
			if path.Clean("/srv/static/"+dec) == "/etc/passwd" {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
				return
			}
			fmt.Fprint(w, "body{}")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestStaticTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(staticSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
		if vulnerable && len(fs) == 1 && fs[0].Evidence.Data["technique"] != "encoded-slash" {
			t.Errorf("technique %q", fs[0].Evidence.Data["technique"])
		}
	}
}

// TestStaticTraversalWebInf: a Java container whose WEB-INF protection
// misses a dot segment written as %2e (Jetty 9.4.37, CVE-2021-28164)
// serves web.xml through it; one that refuses it, or a site not on Java,
// isn't reported.
func TestStaticTraversalWebInf(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ java, vulnerable, want bool }{{true, true, true}, {true, false, false}, {false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.java {
				w.Header().Add("Set-Cookie", "JSESSIONID=node0abc; Path=/")
			}
			switch r.RequestURI {
			case "/%2e/WEB-INF/web.xml":
				if tt.vulnerable {
					fmt.Fprint(w, `<?xml version="1.0"?><web-app version="3.1"></web-app>`)
					return
				}
				http.NotFound(w, r)
			case "/":
				fmt.Fprint(w, "<html>app</html>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if (len(fs) == 1) != tt.want {
			t.Errorf("%+v: %v", tt, fs)
		}
	}
}

// TestStaticTraversalTruncatedUTF8: on Java, segments of UTF-8 characters
// whose low bytes spell .%u002e climb out (Spring on Jetty,
// CVE-2025-41242); elsewhere they aren't sent.
func TestStaticTraversalTruncatedUTF8(t *testing.T) {
	t.Parallel()
	for _, java := range []bool{true, false} {
		var sent bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if java {
				w.Header().Add("Set-Cookie", "JSESSIONID=node0abc; Path=/")
			}
			switch {
			case strings.HasPrefix(r.RequestURI, "/阮严灵丰丰甲来/") && strings.HasSuffix(r.RequestURI, "/etc/passw%64"):
				sent = true
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			case r.RequestURI == "/":
				fmt.Fprint(w, "<html>app</html>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if sent != java || (len(fs) == 1) != java || (java && fs[0].Evidence.Data["technique"] != "truncated-utf8") {
			t.Errorf("java %v: sent %v, %v", java, sent, fs)
		}
	}
}

// TestStaticTraversalListing: a server that refuses files above its root
// (403) but lists directories there (serve before 6.4.9, CVE-2018-3712) is
// reported through its listing of /etc; one that refuses the listing too
// isn't.
func TestStaticTraversalListing(t *testing.T) {
	for _, lists := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := r.URL.EscapedPath()
			if !strings.Contains(raw, "%2e%2e/") {
				fmt.Fprint(w, `<html><a href="/docs/intro.html">intro</a></html>`)
				return
			}
			switch {
			case strings.HasSuffix(raw, "/etc/") && lists:
				fmt.Fprint(w, `<ul><li><a href="/../../etc/group">group</a><li><a href="/../../etc/hosts">hosts</a>`+
					`<li><a href="/../../etc/passwd">passwd</a></ul>`)
			case strings.HasPrefix(path.Base(raw), "passwd") || strings.HasSuffix(raw, "/etc/"):
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
		srv.Close()
		found := enginetest.Find(rep, "http.static-traversal")
		if (len(found) == 1) != lists || (lists && !strings.HasSuffix(found[0].Evidence.Payload, "etc/")) {
			t.Errorf("lists %v: %+v", lists, found)
		}
	}
}
