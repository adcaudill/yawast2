package web_test

import (
	"context"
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
	"github.com/adcaudill/yawast2/internal/facts"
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

// springCleanPath cleans a path as Spring's StringUtils.cleanPath does:
// an empty segment counts as a directory a ".." removes.
func springCleanPath(p string) string {
	parts := strings.Split(p, "/")
	var out []string
	tops := 0
	for i := len(parts) - 1; i >= 0; i-- {
		switch parts[i] {
		case ".":
		case "..":
			tops++
		default:
			if tops > 0 {
				tops--
				continue
			}
			out = append([]string{parts[i]}, out...)
		}
	}
	for ; tops > 0; tops-- {
		out = append([]string{".."}, out...)
	}
	return strings.Join(out, "/")
}

// TestStaticTraversalEmptySegments: Spring's functional web framework
// before 6.1.13 (CVE-2024-38816) decoded the path, checked it with
// cleanPath (which empty segments fool) and opened it as the system
// resolves it; it's found through a "." and encoded slashes before the
// climb. Leading slashes are stripped first, as Spring did.
func TestStaticTraversalEmptySegments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.EscapedPath()
		if !strings.HasPrefix(raw, "/files/") {
			fmt.Fprint(w, `<html><link rel="stylesheet" href="/files/site.css"></html>`)
			return
		}
		rel, err := url.PathUnescape(strings.TrimPrefix(raw, "/files/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		rel = strings.TrimLeft(rel, "/")
		if strings.Contains(springCleanPath(rel), "../") || strings.HasPrefix(springCleanPath(rel), "..") {
			http.NotFound(w, r)
			return
		}
		if path.Clean("/srv/app/files/"+rel) == "/etc/passwd" {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/sh\n")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
	found := enginetest.Find(rep, "http.static-traversal")
	if len(found) != 1 || found[0].Evidence.Data["technique"] != "dot-encoded-slashes-first" {
		t.Fatalf("%+v", found)
	}
}

// TestStaticTraversalRewrite: Apache httpd before 2.4.60 with a rewrite
// of /html/(.*) to /$1.html (CVE-2024-38475): a %3F in the back-reference
// cuts the suffix off, so /html/usr/share/common-licenses/GPL-3%3F serves
// the licence; 2.4.60 doesn't, nor does a server that isn't Apache.
func TestStaticTraversalRewrite(t *testing.T) {
	const gpl = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n"
	for _, tt := range []struct {
		server string
		vuln   bool
	}{{"Apache/2.4.59 (Unix)", true}, {"Apache/2.4.60 (Unix)", false}, {"nginx", false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", tt.server)
			raw := r.URL.EscapedPath()
			switch {
			case raw == "/":
				fmt.Fprint(w, `<html><a href="/html/about">About</a></html>`)
			case raw == "/html/about":
				fmt.Fprint(w, "<h1>About</h1>")
			case strings.HasPrefix(raw, "/html/"):
				// /html/(.*) -> /$1.html, %3F decoded into "?" before 2.4.60
				rest := strings.TrimPrefix(raw, "/html")
				if tt.vuln && strings.HasPrefix(tt.server, "Apache") {
					rest = strings.ReplaceAll(rest, "%3F", "?")
				}
				file, _, _ := strings.Cut(rest+".html", "?")
				if file == "/usr/share/common-licenses/GPL-3" {
					fmt.Fprint(w, gpl)
					return
				}
				http.Error(w, "Forbidden", http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
		srv.Close()
		found := enginetest.Find(rep, "http.static-traversal")
		if got := len(found) == 1 && found[0].Evidence.Data["technique"] == "rewrite-truncation"; got != tt.vuln {
			t.Errorf("%s: %+v", tt.server, found)
		}
	}
}

// loadedFrame seeds a file only the rendered pages loaded: a frame a
// script added (facts.LoadedFiles).
type loadedFrame struct{ url string }

func (loadedFrame) Meta() engine.Meta {
	return engine.Meta{ID: "test.loaded-frame", Name: "loaded frame", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (l loadedFrame) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.LoadedFiles, l.url)
	return nil
}

// TestStaticTraversalLoadedFrame: a component's directory that only a
// rendered page's frame names (Streamlit before 1.11.1, CVE-2022-35918),
// beside the site's many script directories, is climbed out of.
func TestStaticTraversalLoadedFrame(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := r.URL.EscapedPath()
			switch {
			case raw == "/":
				fmt.Fprint(w, `<html><script src="/static/js/a.js"></script><script src="/static/css/b.js"></script>`+
					`<script src="/vendor/x/c.js"></script><script src="/vendor/y/d.js"></script><div id="root"></div></html>`)
			case strings.HasPrefix(raw, "/component/lab/"):
				rest := strings.TrimPrefix(r.URL.Path, "/component/lab/")
				if rest == "index.html" {
					fmt.Fprint(w, "<html>component</html>")
					return
				}
				if vulnerable && path.Clean("/srv/component/"+rest) == "/etc/passwd" {
					fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
					return
				}
				http.NotFound(w, r)
			case strings.HasSuffix(raw, ".js"):
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprint(w, "1")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5},
			loadedFrame{url: srv.URL + "/component/lab/index.html?streamlitUrl=x"}, web.StaticTraversal{})
		srv.Close()
		if got := len(enginetest.Find(rep, "http.static-traversal")) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestStaticTraversalWebInfEmptySegment: on Java, a server that resolves
// /<dir>//../WEB-INF/web.xml to the deployment descriptor (Gitblit 1.9.3,
// CVE-2022-31268) is reported; one that refuses it isn't.
func TestStaticTraversalWebInfEmptySegment(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Set-Cookie", "JSESSIONID=node0abc; Path=/")
			switch {
			case r.RequestURI == "/":
				fmt.Fprint(w, `<html><link rel="stylesheet" href="/bootstrap/site.css"></html>`)
			case r.RequestURI == "/bootstrap/site.css":
				w.Header().Set("Content-Type", "text/css")
				fmt.Fprint(w, "body{}")
			case r.RequestURI == "/bootstrap//../WEB-INF/web.xml" && vulnerable:
				fmt.Fprint(w, `<?xml version="1.0"?><web-app version="3.0"></web-app>`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if got := len(fs) == 1 && strings.Contains(fs[0].Location.URL, "//../WEB-INF"); got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
	}
}

// TestStaticTraversalEmptyHost: a server in virtual host mode that opens
// <host>/<path> serves /etc/passwd for an empty Host header (mini_httpd
// before 1.30, CVE-2018-18778); one that refuses it isn't reported.
func TestStaticTraversalEmptyHost(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "" && r.URL.Path == "/etc/passwd" && vulnerable {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.StaticTraversal{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			got = got || f.Evidence.Data["technique"] == "empty-host"
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestStaticTraversalCRDots: a server that drops carriage returns from the
// path after its check for "/../" (Nostromo before 1.9.7,
// CVE-2019-16278) serves /etc/passwd for /.%0d./…; one that keeps them
// doesn't.
func TestStaticTraversalCRDots(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uri := r.RequestURI
			if uri == "/" {
				fmt.Fprint(w, "<html>nostromo</html>")
				return
			}
			if strings.Contains(uri, "/../") || strings.Contains(strings.ToLower(uri), "%2e") || strings.Contains(strings.ToLower(uri), "%2f") {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if vulnerable && strings.Contains(uri, ".%0d./") && strings.HasSuffix(uri, "etc/passwd") {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
		if vulnerable && len(fs) == 1 && fs[0].Evidence.Data["technique"] != "cr-dots" {
			t.Errorf("technique %q", fs[0].Evidence.Data["technique"])
		}
	}
}

// TestStaticTraversalReferer: a router that answers only what came from its
// own pages (TP-Link's TL-WR841N, CVE-2015-3035) still gives the file away.
func TestStaticTraversalReferer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><head><script src="/login/encrypt.js"></script></head></html>`)
		case r.Header.Get("Referer") != "http://"+r.Host+"/":
			fmt.Fprint(w, "You have no authority to access this router!")
		case strings.HasPrefix(r.URL.Path, "/login/../") && path.Clean(r.URL.Path) == "/etc/passwd":
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/sh\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
	if fs := enginetest.Find(rep, "http.static-traversal"); len(fs) != 1 {
		t.Errorf("%d findings, want 1", len(fs))
	}
}
