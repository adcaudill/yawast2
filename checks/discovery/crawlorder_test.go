package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// TestCrawlNewPagesFirst: with more URLs than the limit, a page the menu
// lists last is fetched before the variants of lists already seen, and a
// page only a script names is fetched, and dropped when it doesn't exist.
func TestCrawlNewPagesFirst(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		for i := range 20 {
			for s := range 5 {
				fmt.Fprintf(w, `<a href="/list%c?sort=%d">x</a>`, 'a'+i, s)
			}
		}
		fmt.Fprint(w, `<a href="/area/last">last</a><script>var menu = [{"url":"\/menu\/item.php"},{"url":"\/menu\/gone.php"}]</script>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/menu/gone.php" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/area/last" {
			fmt.Fprint(w, `<a href="/area/deep">deep</a>`)
		}
		fmt.Fprintf(w, `<a href="%s?print=1">print</a>`, r.URL.Path)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	got := map[string]int{}
	enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, Crawl{MaxPages: 50}, pagePaths{got})
	for i := range 20 {
		if p := fmt.Sprintf("/list%c", 'a'+i); got[p] == 0 {
			t.Errorf("%s not fetched", p)
		}
	}
	for _, p := range []string{"/area/last", "/area/deep", "/menu/item.php"} {
		if got[p] == 0 {
			t.Errorf("%s not fetched", p)
		}
	}
	if got["/menu/gone.php"] != 0 {
		t.Error("a page only a script names is kept, though it doesn't exist")
	}
}

type pagePaths struct{ got map[string]int }

func (pagePaths) Meta() engine.Meta {
	return engine.Meta{ID: "test.page-paths", Name: "pages", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c pagePaths) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Pages) {
		c.got[p.Request.URL.Path]++
	}
	return nil
}

// TestPageShape: a screen an action picks is a page of its own; records and
// ways to sort a list aren't.
func TestPageShape(t *testing.T) {
	shape := func(s string) string {
		u, _ := url.Parse("http://x" + s)
		return pageShape(u)
	}
	for _, same := range [][2]string{{"/card.php?id=1", "/card.php?id=2&sortfield=name"}, {"/user/12", "/user/15"}, {"/c?action=1", "/c?action=2"}} {
		if shape(same[0]) != shape(same[1]) {
			t.Errorf("%s and %s are told apart", same[0], same[1])
		}
	}
	if shape("/card.php?id=1") == shape("/card.php?id=1&action=add_price") || shape("/c?action=edit") == shape("/c?action=create") {
		t.Error("an action's screen isn't told apart")
	}
}
