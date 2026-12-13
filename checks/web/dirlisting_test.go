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
	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestListingSignatures(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>`:                             "apache/nginx",
		`<pre><A HREF="/">[To Parent Directory]</A><br><br> 1/2/2024  3:04 PM        &lt;dir&gt; <A HREF="/x/">x</A>`: "iis",
		` 1/2/2024  3:04 PM        1024 <A HREF="/a.txt">a.txt</A>`:                                                   "iis",
		`<html><head><title>Directory Listing For [/docs/]</title>`:                                                   "tomcat",
		`<title>Directory listing for /tmp/</title>`:                                                                  "python",
		`<title>Directory: /static/</title>`:                                                                          "jetty",
		`<title>listing directory /public</title>`:                                                                    "node serve-index",
		"<pre>\n<a href=\"a.txt\">a.txt</a>\n</pre>":                                                                  "go",
		// Prose about listings is not a listing.
		`<html><title>Hardening Apache</title><p>Apache shows "Index of /" pages when indexes are on.</p>`: "",
		`<html><title>Docs</title><pre><a href="/x">x</a></pre>`:                                           "",
	} {
		ex := &httpx.Exchange{Response: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}}, Body: []byte(body)}
		if got := listingServer(ex); got != want {
			t.Errorf("listingServer(%.50q) = %q, want %q", body, got, want)
		}
	}
}

func TestDirListing(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/files/report.html">r</a><a href="/private/a/b.html">b</a><a href="/open/">open</a></html>`)
	})
	mux.HandleFunc("/files/report.html", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>report</html>") })
	mux.HandleFunc("/files/", func(w http.ResponseWriter, _ *http.Request) { // never linked: found by probing
		fmt.Fprint(w, `<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>
<a href="?C=N;O=D">Name</a><a href="../">Parent Directory</a><a href="report.html">report.html</a><a href="old.zip">old.zip</a>`)
	})
	mux.HandleFunc("/open/{$}", func(w http.ResponseWriter, _ *http.Request) { // linked and crawled
		fmt.Fprint(w, `<title>Directory listing for /open/</title><a href="x.txt">x.txt</a>`)
	})
	mux.HandleFunc("/private/", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "Forbidden", http.StatusForbidden) })
	mux.HandleFunc("/private/a/b.html", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>b</html>") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, DirListing{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleDirListing) {
		got[f.Key] = f.Evidence.Data["server"] + "/" + f.Evidence.Data["entries"]
	}
	want := map[string]string{"/files/": "apache/nginx/2", "/open/": "python/1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("listings = %v, want %v", got, want)
	}
}
