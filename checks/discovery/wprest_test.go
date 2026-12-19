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

// TestWPInTurn: routes are taken a namespace at a time, in turn.
func TestWPInTurn(t *testing.T) {
	routes := []string{"/lp/v1/b", "/big/v1/a", "/big/v1/b", "/big/v1/c", "/lp/v1/a", "/pm/v1/a"}
	got := wpInTurn(routes, func(r string) string { return strings.Join(strings.Split(r, "/")[1:3], "/") })
	want := []string{"/big/v1/a", "/lp/v1/a", "/pm/v1/a", "/big/v1/b", "/lp/v1/b", "/big/v1/c"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("%v", got)
	}
}

type paramsPoints struct{ got *[]string }

func (paramsPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.params-points", Name: "params points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c paramsPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if strings.HasPrefix(p.Source, "params@") {
			*c.got = append(*c.got, p.URL.Path+" "+p.Name)
		}
	}
	return nil
}

// TestWPRestRefusedRoute: a plugin route declaring no parameters that
// refuses (401) until it's sent the one it reads (Paid Memberships Pro's
// order route, code) gets that parameter found by discovery.params; one
// that refuses whatever it's sent gets none.
func TestWPRestRefusedRoute(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><link rel='https://api.w.org/' href='/wp-json/' /></head><body>Shop</body></html>`)
	})
	mux.HandleFunc("/wp-json/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"routes":{
			"/shop/v1/order":{"namespace":"shop/v1","endpoints":[{"methods":["GET"],"args":[]}]},
			"/shop/v1/admin":{"namespace":"shop/v1","endpoints":[{"methods":["GET"],"args":[]}]}
		}}`)
	})
	forbidden := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}`)
	}
	mux.HandleFunc("/wp-json/shop/v1/order", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("code") == "" {
			forbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	mux.HandleFunc("/wp-json/shop/v1/admin", func(w http.ResponseWriter, _ *http.Request) { forbidden(w) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 5}, WPRest{}, Params{}, paramsPoints{got: &got})
	if fmt.Sprint(got) != "[/wp-json/shop/v1/order code]" {
		t.Errorf("points %v", got)
	}
}
