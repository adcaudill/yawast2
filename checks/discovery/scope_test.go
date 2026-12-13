package discovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
)

// TestCrawlStaysUnderTargetPath: a target with a path is an application;
// the crawl doesn't wander to the rest of the host.
func TestCrawlStaysUnderTargetPath(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/":
			fmt.Fprint(w, `<html><a href="/app/page?id=1">in</a> <a href="/other/page?id=2">out</a> <a href="/app">self</a></html>`)
		default:
			fmt.Fprint(w, `<html>ok</html>`)
		}
	}))
	defer srv.Close()
	var pages, points []string
	crawlRun(t, srv.URL+"/app/", &pages, &points)
	if !slices.Contains(pages, "/app/page") || slices.Contains(pages, "/other/page") {
		t.Errorf("pages: %v", pages)
	}
	if slices.Contains(points, "/other/page#id") {
		t.Errorf("points: %v", points)
	}
}

func crawlRun(t *testing.T, target string, pages, points *[]string) {
	t.Helper()
	crawlPagesInto(t, target, engine.Settings{}, Crawl{MaxPages: 20}, pages, points)
}
