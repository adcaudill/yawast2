package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// inputPoints lists the cookie and header points discovery.inputs made.
type inputPoints struct{ got *[]string }

func (inputPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.input-points", Name: "input points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c inputPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if p.Location == "cookie" || p.Location == "header" {
			*c.got = append(*c.got, string(p.Location)+" "+p.Name+" "+p.URL.Path+" "+p.Value)
		}
	}
	return nil
}

func TestInputs(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sort", Value: "name", Path: "/"})     //nolint:gosec // a test site
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc", Path: "/"}) //nolint:gosec // a test site
		fmt.Fprint(w, `<html><a href="/list">list</a> <a href="/region">region</a> <a href="/about">about</a> <a href="/shop/">shop</a></html>`)
	})
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) { // reads the sort cookie
		sort := "name"
		if c, err := r.Cookie("sort"); err == nil {
			sort = c.Value
		}
		fmt.Fprintf(w, "<html>sorted by %s</html>", strings.ReplaceAll(sort, "<", ""))
	})
	mux.HandleFunc("/region", func(w http.ResponseWriter, r *http.Request) { // varies on X-Region
		w.Header().Set("Vary", "X-Region, Accept-Encoding")
		fmt.Fprintf(w, "<html>region %q</html>", r.Header.Get("X-Region"))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>about</html>") })
	// A form that stores lookup in a cookie (no Set-Cookie seen by the
	// crawl: it's a POST), and the page beside it that reads it.
	mux.HandleFunc("/shop/{$}", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("lookup"); err == nil {
			fmt.Fprintf(w, "<html>no item %s</html>", strings.ReplaceAll(c.Value, "<", ""))
			return
		}
		fmt.Fprint(w, `<html><a href="/shop/set">set</a></html>`)
	})
	mux.HandleFunc("/shop/set", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/shop/set"><input name="lookup"><input type="submit" name="Submit"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 10}, Inputs{}, inputPoints{got: &got})
	slices.Sort(got)
	// The form's field, empty, is filled as a person would (inject.PlausibleFor).
	want := []string{"cookie lookup /shop/ yawast", "cookie sort /list name", "header X-Region /region "}
	if !slices.Equal(got, want) {
		t.Errorf("points: %q, want %q", got, want)
	}
	if obs := enginetest.Observations(rep, "injection.inputs"); len(obs) != 1 {
		t.Errorf("observation: %+v", obs)
	}
}
