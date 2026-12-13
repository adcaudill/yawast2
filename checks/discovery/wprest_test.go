package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

type wpRestPoints struct{ got *[]string }

func (wpRestPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.wp-rest-points", Name: "wp-rest points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c wpRestPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if strings.HasPrefix(p.Source, "wp-json@") {
			*c.got = append(*c.got, p.URL.Path+" "+p.Name)
		}
	}
	return nil
}

// TestWPRest: a plugin's GET routes from the API index (args given as an
// object, or [] for none), WordPress's own and non-GET routes left out.
func TestWPRest(t *testing.T) {
	t.Parallel()
	var fetched []string
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><link rel='https://api.w.org/' href='/wp-json/' /></head><body>Blog</body></html>`)
	})
	mux.HandleFunc("/wp-json/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"routes":{
			"/":{"namespace":"","endpoints":[{"methods":["GET"],"args":[]}]},
			"/wp/v2/posts":{"namespace":"wp/v2","endpoints":[{"methods":["GET"],"args":{"search":{"type":"string"}}}]},
			"/maps/v1":{"namespace":"maps/v1","endpoints":[{"methods":["GET"],"args":{"namespace":{"default":"maps/v1"}}}]},
			"/maps/v1/markers(\\/\\d+)?":{"namespace":"maps/v1","endpoints":[{"methods":["GET"],"args":[]},{"methods":["DELETE"],"args":[]}]},
			"/stats/v1/hit":{"namespace":"stats/v1","endpoints":[{"methods":["GET"],"args":{"page_uri":{"type":"string"},"user_id":{"type":"integer"}}}]},
			"/stats/v1/item/(?P<id>[\\d]+)":{"namespace":"stats/v1","endpoints":[{"methods":["GET"],"args":{"id":{"type":"integer"}}}]},
			"/stats/v1/save":{"namespace":"stats/v1","endpoints":[{"methods":["POST"],"args":{"value":{}}}]}
		}}`)
	})
	mux.HandleFunc("/wp-json/", func(w http.ResponseWriter, r *http.Request) {
		fetched = append(fetched, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 5}, WPRest{}, wpRestPoints{got: &got})
	sort.Strings(fetched)
	sort.Strings(got)
	if fmt.Sprint(fetched) != "[/wp-json/maps/v1/markers /wp-json/stats/v1/hit /wp-json/stats/v1/item/1]" {
		t.Errorf("fetched %v", fetched)
	}
	if fmt.Sprint(got) != "[/wp-json/stats/v1/hit page_uri /wp-json/stats/v1/hit user_id /wp-json/stats/v1/item/1 id]" {
		t.Errorf("points %v", got)
	}
}
