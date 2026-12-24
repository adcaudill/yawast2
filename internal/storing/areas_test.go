package storing_test

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/storing"
)

// record is one the site below keeps, edited at its address and /edit.
type record struct{ name, text string }

// areaCheck has the map made, and records which forms have an area.
type areaCheck struct{ areas map[string]*engine.Area }

func (areaCheck) Meta() engine.Meta {
	return engine.Meta{ID: "test.areas", Name: "areas", Description: "test fixture", Phase: engine.PhaseStore, Intrusiveness: engine.Intrusive}
}

func (c areaCheck) Run(ctx context.Context, env *engine.Env) error {
	storing.MapOf(ctx, env)
	of, ok := engine.Get(env.KB, facts.WriteAreas)
	if !ok {
		return nil
	}
	for _, p := range facts.InjectionPoints(env) {
		if p.Method == http.MethodPost {
			c.areas[p.URL.Path] = of(p)
		}
	}
	return nil
}

// TestAreas: two pages of a book are apart; the book their addresses are
// in isn't, nor a banner every form's page shows, nor two forms of one
// record; a form that creates may write anywhere.
func TestAreas(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	recs := map[string]*record{"/books/lab": {"Lab book", "about"}, "/books/lab/page/one": {"Page one", "first"},
		"/books/lab/page/two": {"Page two", "second"}, "/banner": {"Banner", "welcome all"}, "/me": {"Profile", "my text"}}
	var comments []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		form := func(action string, rec *record) string {
			return `<form method="post" action="` + action + `"><input type="hidden" name="_method" value="PUT"><textarea name="text">` +
				html.EscapeString(rec.text) + `</textarea><button>Save</button></form>`
		}
		edit := strings.HasSuffix(r.URL.Path, "/edit")
		at := strings.TrimSuffix(r.URL.Path, "/edit")
		rec := recs[strings.Replace(at, "/me/quick", "/me", 1)]
		switch {
		case r.URL.Path == "/":
			for p := range recs {
				fmt.Fprintf(w, `<a href="%s">x</a><a href="%s/edit">edit</a>`, p, p)
			}
			fmt.Fprint(w, `<a href="/me/quick/edit">quick</a><a href="/comments">c</a>`)
		case r.URL.Path == "/comments":
			if r.Method == http.MethodPost {
				comments = append(comments, r.FormValue("comment"))
			}
			fmt.Fprint(w, `<form method="post"><textarea name="comment"></textarea><button>Post</button></form>`+html.EscapeString(strings.Join(comments, " ")))
		case rec == nil:
			http.NotFound(w, r)
		case r.Method == http.MethodPost:
			rec.text = r.FormValue("text")
			http.Redirect(w, r, at, http.StatusFound)
		case edit:
			fmt.Fprint(w, form(at, rec))
			if at == "/books/lab/page/one" {
				fmt.Fprint(w, "<p>"+html.EscapeString(recs["/banner"].text)+"</p>")
			}
		default:
			fmt.Fprint(w, "<h1>"+rec.name+"</h1>"+html.EscapeString(rec.text))
		}
	}))
	defer srv.Close()
	c := areaCheck{areas: map[string]*engine.Area{}}
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 40, MaxDepth: 2}, c)
	for _, p := range []string{"/books/lab", "/books/lab/page/one", "/books/lab/page/two", "/banner", "/me", "/me/quick"} {
		if c.areas[p] == nil {
			t.Fatalf("no area for %s: %v", p, c.areas)
		}
	}
	if a, ok := c.areas["/comments"]; !ok || a != nil {
		t.Errorf("a form that creates: %v %v", ok, a)
	}
	for _, x := range []struct {
		a, b  string
		apart bool
	}{
		{"/books/lab/page/one", "/books/lab/page/two", true}, {"/me", "/books/lab/page/one", true}, {"/me", "/banner", true},
		{"/books/lab", "/books/lab/page/one", false}, {"/me", "/me/quick", false}, {"/banner", "/books/lab/page/one", false},
		{"/banner", "/books/lab/page/two", true},
	} {
		if got := c.areas[x.a].Apart(c.areas[x.b]); got != x.apart {
			t.Errorf("%s and %s: apart %v, want %v (%+v, %+v)", x.a, x.b, got, x.apart, c.areas[x.a], c.areas[x.b])
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if recs["/me"].text != "my text" || recs["/banner"].text != "welcome all" {
		t.Errorf("not put back: %+v %+v", recs["/me"], recs["/banner"])
	}
}
