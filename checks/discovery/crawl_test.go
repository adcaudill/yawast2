package discovery

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// treeSite serves a tree: each /n links to /n*3+1 .. /n*3+3, plus a
// calendar trap whose pages link to the next month forever. Responses are
// delayed randomly so parallel fetches complete out of order.
func treeSite(calHits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(rand.IntN(3)) * time.Millisecond) //nolint:gosec // test jitter
		if r.URL.Path == "/cal" {
			calHits.Add(1)
			m, _ := strconv.Atoi(r.URL.Query().Get("m"))
			fmt.Fprintf(w, `<html><a href="/cal?m=%d">next</a></html>`, m+1)
			return
		}
		n := 0
		if r.URL.Path != "/" {
			n, _ = strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		}
		var b strings.Builder
		b.WriteString("<html>")
		if n == 0 {
			b.WriteString(`<a href="/cal?m=1">calendar</a>`)
		}
		for i := 1; i <= 3; i++ {
			fmt.Fprintf(&b, `<a href="/%d">%d</a>`, n*3+i, n*3+i)
		}
		b.WriteString("</html>")
		fmt.Fprint(w, b.String())
	}))
}

func crawlPages(t *testing.T, target string, settings engine.Settings, c Crawl) []string {
	t.Helper()
	var pages, points []string
	crawlPagesInto(t, target, settings, c, &pages, &points)
	return pages
}

func crawlPagesInto(t *testing.T, target string, settings engine.Settings, c Crawl, pages, points *[]string) {
	t.Helper()
	enginetest.RunWith(t, target, engine.Passive, settings, recon.Root{}, c, capture{pages: pages, points: points})
}

func TestCrawlBudgetFromSettings(t *testing.T) {
	t.Parallel()
	var cal atomic.Int32
	srv := treeSite(&cal)
	defer srv.Close()
	if got := crawlPages(t, srv.URL+"/", engine.Settings{MaxPages: 7}, Crawl{}); len(got) != 7 {
		t.Errorf("crawled %d pages, want 7 (--max-pages)", len(got))
	}
	if got := crawlPages(t, srv.URL+"/", engine.Settings{MaxPages: 7}, Crawl{MaxPages: 3}); len(got) != 3 {
		t.Errorf("crawled %d pages, want 3 (explicit MaxPages)", len(got))
	}
}

func TestCrawlDeterministicAndTrapResistant(t *testing.T) {
	t.Parallel()
	var cal atomic.Int32
	srv := treeSite(&cal)
	defer srv.Close()
	first := crawlPages(t, srv.URL+"/", engine.Settings{MaxPages: 120}, Crawl{})
	if len(first) != 120 {
		t.Fatalf("crawled %d pages, want 120", len(first))
	}
	for range 3 {
		if again := crawlPages(t, srv.URL+"/", engine.Settings{MaxPages: 120}, Crawl{}); strings.Join(again, " ") != strings.Join(first, " ") {
			t.Fatal("crawl results differ between runs")
		}
	}
	if per := cal.Load() / 4; per > maxQueryVariants {
		t.Errorf("calendar trap: %d fetches per crawl, want at most %d", per, maxQueryVariants)
	}
	// The default depth (5) reaches /121..: depth 5 pages are numbered from 121.
	deep := crawlPages(t, srv.URL+"/", engine.Settings{MaxPages: 1000}, Crawl{})
	if s := " " + strings.Join(deep, " ") + " "; !strings.Contains(s, " /121 ") || strings.Contains(s, " /364 ") {
		t.Errorf("depth limit: %d pages crawled", len(deep))
	}
}

func TestCrawlObservations(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><a href="/a?id=1">a</a><a href="/b">b</a><form action="/search"><input name="q"></form></html>`)
		default:
			fmt.Fprint(w, `<html>page</html>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, engine.Settings{MaxPages: 2}, recon.Root{}, Crawl{})
	c := enginetest.Observations(rep, "crawl")
	if len(c) != 1 || c[0].Data["pages"] != "2" || c[0].Data["forms"] != "1" || c[0].Data["stopped_at_limit"] != "true" ||
		c[0].Data["injection_points"] != "2" {
		t.Errorf("crawl: %+v", c)
	}
	p := enginetest.Observations(rep, "injection.points")
	if len(p) != 1 || strings.Join(p[0].Items, "|") != "GET /a id (query)|GET /search q (query)" {
		t.Errorf("injection points: %+v", p)
	}
}

// TestCrawlDefersThrottled: pages on a route refusing requests as too many
// for a while (Retry-After past the longest pause waited on) are put off;
// the crawl goes on to the other pages, and comes back for them.
func TestCrawlDefersThrottled(t *testing.T) {
	t.Parallel()
	opens := time.Now().Add(5 * time.Second)
	var mu sync.Mutex
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/export/") && time.Now().Before(opens) {
			w.Header().Set("Retry-After", "4")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		mu.Lock()
		order = append(order, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/books/a">a</a><a href="/books/a/export/html">e1</a><a href="/books/b/export/pdf">e2</a></body></html>`)
		case "/books/a":
			fmt.Fprint(w, `<html><body><a href="/books/c">c</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>page</body></html>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 20})
	_ = rep
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(order, " ")
	i, j := strings.Index(got, "/books/c"), strings.Index(got, "/export/")
	if i < 0 || j < 0 || i > j || !strings.Contains(got, "/books/a/export/html") || !strings.Contains(got, "/books/b/export/pdf") {
		t.Errorf("crawled in order: %s", got)
	}
}
