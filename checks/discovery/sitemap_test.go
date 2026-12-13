package discovery

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// capture records what discovery published, for assertions.
type capture struct {
	pages  *[]string
	points *[]string
}

func (capture) Meta() engine.Meta {
	return engine.Meta{ID: "test.capture", Name: "capture", Description: "test fixture", Phase: engine.PhaseAnalysis}
}

func (c capture) Run(_ context.Context, env *engine.Env) error {
	for _, ex := range facts.SortedPages(env.KB) {
		*c.pages = append(*c.pages, ex.Request.URL.Path)
	}
	for _, p := range engine.Slice(env.KB, facts.Points) {
		*c.points = append(*c.points, p.URL.Path+"#"+p.Name)
	}
	return nil
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// goneHits counts requests for /gone/, a robots.txt path that does not exist.
var goneHits atomic.Int32

// sitemapSite serves robots.txt -> index -> (url set, gzip url set, a
// sitemap on another host), a soft-404 HTML page at /sitemap.xml, and an
// orphan page reachable only through the sitemap.
func sitemapSite(t *testing.T, other *httptest.Server) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/about">About</a></body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<html>about</html>`) })
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "User-agent: *\nDisallow: /gone/\nDisallow: /staging/*.bak$\nSitemap: %s/sitemap_index.xml\nSitemap: %s/elsewhere.xml\n", srv.URL, other.URL)
	})
	mux.HandleFunc("/sitemap_index.xml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%[1]s/sitemaps/pages.xml</loc></sitemap>
<sitemap><loc>%[1]s/sitemaps/archive.xml.gz</loc></sitemap>
<sitemap><loc>%[2]s/child.xml</loc></sitemap>
</sitemapindex>`, srv.URL, other.URL)
	})
	mux.HandleFunc("/sitemaps/pages.xml", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%[1]s/</loc></url><url><loc>%[1]s/about</loc></url><url><loc>%[2]s/offsite</loc></url>
<url><loc>%[1]s/logout</loc></url></urlset>`, srv.URL, other.URL)
	})
	mux.HandleFunc("/sitemaps/archive.xml.gz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-gzip")
		_, _ = w.Write(gz(fmt.Sprintf(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/archive/entry?title=hello</loc></url></urlset>`, srv.URL)))
	})
	mux.HandleFunc("/staging/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/staging/orders?ref=A1">orders</a></html>`)
	})
	mux.HandleFunc("/staging/orders", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<html>orders</html>`) })
	mux.HandleFunc("/gone/", func(w http.ResponseWriter, r *http.Request) { goneHits.Add(1); http.NotFound(w, r) })
	mux.HandleFunc("/archive/entry", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<html>entry</html>`) })
	mux.HandleFunc("/logout", func(http.ResponseWriter, *http.Request) { t.Error("crawler followed /logout from the sitemap") })
	// Soft 404: every unknown path returns 200 HTML.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<html>Page not found</html>`) })
	srv = httptest.NewServer(mux)
	return srv
}

func TestSitemapSeedsCrawl(t *testing.T) {
	t.Parallel()
	var offHost atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { offHost.Add(1) }))
	defer other.Close()
	srv := sitemapSite(t, other)
	defer srv.Close()

	var pages, points []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, Sitemap{}, Crawl{MaxPages: 10, MaxDepth: 2},
		capture{pages: &pages, points: &points})

	if len(rep.Findings) != 0 {
		t.Errorf("sitemaps are observations, not findings: %v", enginetest.RuleIDs(rep))
	}
	found := enginetest.Observations(rep, "sitemap")
	if len(found) != 1 {
		t.Fatalf("sitemap observations: %+v", rep.Observations)
	}
	o := found[0]
	want := map[string]string{"source": "robots.txt", "format": "sitemapindex", "child_sitemaps": "3",
		"page_urls": "5", "in_scope": "4", "truncated": "false", "compressed": "false"}
	for k, v := range want {
		if o.Data[k] != v {
			t.Errorf("data[%s] = %q, want %q (all: %v)", k, o.Data[k], v, o.Data)
		}
	}
	if !strings.HasSuffix(o.Subject, "/sitemap_index.xml") {
		t.Errorf("subject = %s", o.Subject)
	}
	robots := enginetest.Observations(rep, "robots.txt")
	if len(robots) != 1 || strings.Join(robots[0].Items, " ") != "/gone/ /staging/" ||
		!strings.Contains(robots[0].Data["sitemaps"], "/sitemap_index.xml") {
		t.Errorf("robots.txt observation: %+v", robots)
	}
	if offHost.Load() != 0 {
		t.Errorf("%d requests to another host", offHost.Load())
	}
	if !strings.Contains(strings.Join(pages, " "), "/archive/entry") {
		t.Errorf("orphan page not crawled: %v", pages)
	}
	if !strings.Contains(strings.Join(points, " "), "/archive/entry#title") {
		t.Errorf("sitemap query parameter not an injection point: %v", points)
	}
	// robots.txt rules seed the crawl too, and pages they link to are crawled;
	// a rule for a path that does not exist leaves no page behind.
	crawled := " " + strings.Join(pages, " ") + " "
	if !strings.Contains(crawled, " /staging/ ") || !strings.Contains(crawled, " /staging/orders ") {
		t.Errorf("robots.txt path not crawled: %v", pages)
	}
	if goneHits.Load() == 0 || strings.Contains(crawled, "/gone/") {
		t.Errorf("missing robots.txt path not requested (%d) or kept as a page: %v", goneHits.Load(), pages)
	}
	if !strings.Contains(strings.Join(points, " "), "/staging/orders#ref") {
		t.Errorf("link from a robots.txt path not an injection point: %v", points)
	}
}

func TestSitemapWellKnownOnly(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, "http://"+r.Host+"/a\nhttp://"+r.Host+"/b\n")
		case "/robots.txt":
			http.NotFound(w, r)
		default:
			fmt.Fprint(w, `<html>hi</html>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, Sitemap{})
	found := enginetest.Observations(rep, "sitemap")
	if len(found) != 1 || found[0].Data["source"] != "well-known path" || found[0].Data["format"] != "text" {
		t.Fatalf("observations: %+v", found)
	}
}

func TestSitemapNoneOnSoft404(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<!DOCTYPE html><html><body>Welcome</body></html>`)
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Passive, Sitemap{}); len(rep.Observations) != 0 {
		t.Errorf("observations: %+v", rep.Observations)
	}
}

func TestSampleSitemapSpreadsAcrossDirectories(t *testing.T) {
	t.Parallel()
	var urls []*url.URL
	for i := range 20 {
		urls = append(urls, &url.URL{Scheme: "https", Host: "x", Path: fmt.Sprintf("/blog/post-%d", i)})
	}
	urls = append(urls, &url.URL{Scheme: "https", Host: "x", Path: "/shop/item"}, &url.URL{Scheme: "https", Host: "x", Path: "/admin/"})
	var got []string
	for _, u := range sampleSitemap(urls, 4) {
		got = append(got, u.Path)
	}
	if strings.Join(got, " ") != "/blog/post-0 /shop/item /admin/ /blog/post-1" {
		t.Errorf("sample = %v", got)
	}
}
