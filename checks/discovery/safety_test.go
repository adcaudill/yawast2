package discovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCrawlLeavesDestructiveAlone: links and forms that look destructive
// are neither followed nor kept as points, and the crawl notes them;
// --destructive lifts that, except for signing out.
func TestCrawlLeavesDestructiveAlone(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		if r.URL.Path != "/" {
			fmt.Fprint(w, `<html>ok</html>`)
			return
		}
		fmt.Fprint(w, `<html>
<a href="/items?id=1">Item</a>
<a href="/items/1/delete">x</a>
<a href="/session/end">Log out</a>
<a href="/archive?id=2" data-confirm="Sure?">Archive</a>
<a href="/forgot">Forgot password?</a>
<form method="post" action="/items/1"><input name="note"><button>Remove item</button></form>
<form method="post" action="/comments"><input name="body"><button>Post</button></form>
</html>`)
	}))
	defer srv.Close()

	run := func(settings engine.Settings) (fetched, points []string, notes []string) {
		hits = nil
		var pages []string
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, settings, recon.Root{}, Crawl{MaxPages: 20},
			capture{pages: &pages, points: &points})
		for _, c := range rep.Checks {
			if c.ID == "discovery.crawl" {
				notes = c.Notes
			}
		}
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(hits), points, notes
	}

	fetched, points, notes := run(engine.Settings{})
	for _, p := range []string{"/items/1/delete", "/session/end", "/archive"} {
		if slices.Contains(fetched, p) {
			t.Errorf("followed %s", p)
		}
	}
	if !slices.Contains(fetched, "/forgot") {
		t.Errorf("did not follow /forgot: %v", fetched)
	}
	if slices.Contains(points, "/items/1#note") || !slices.Contains(points, "/comments#body") || !slices.Contains(points, "/items#id") {
		t.Errorf("points: %v", points)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{"4 requests look destructive", "GET /items/1/delete (deletes data: delete)",
		"GET /session/end (ends the session: log out)", "POST /items/1 (deletes data: remove)", "--destructive"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes lack %q: %s", want, joined)
		}
	}

	fetched, points, _ = run(engine.Settings{Destructive: true})
	if !slices.Contains(fetched, "/items/1/delete") || slices.Contains(fetched, "/session/end") {
		t.Errorf("--destructive fetched: %v", fetched)
	}
	if !slices.Contains(points, "/items/1#note") {
		t.Errorf("--destructive points: %v", points)
	}
}
