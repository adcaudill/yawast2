package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeAlias serves /srv/app/<dir> under the location prefix loc, as nginx's
// alias does: the request's path after loc is appended to the alias
// directory and resolved. With loc "/static" (no slash), /static../ reaches
// /srv/app. fallback answers unknown paths with the index page.
// slugRoute serves a discussion at /d/2-<any slug>/2, as Flarum does: the
// slug with a dot after it is still the discussion, and no alias is involved.
func slugRoute() http.Handler {
	discussion := regexp.MustCompile(`^/d/2-[^/]*/2$`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><body><a href="/d/2-release-notes/2">Release notes</a></body></html>`)
		case discussion.MatchString(r.URL.Path):
			fmt.Fprint(w, "<html><title>Release notes</title><body>the discussion</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func fakeAlias(loc, dir string, fallback bool) http.Handler {
	files := map[string]string{
		"/srv/app/" + dir + "/css/app.css": "body { color: #333; }",
		"/srv/app/settings.py":             "SECRET_KEY = 'x'",
	}
	public := strings.TrimSuffix(loc, "/")
	index := `<html><head><link rel="stylesheet" href="` + public + `/css/app.css"></head><body>app</body></html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		p := r.URL.Path
		if p == "/" {
			fmt.Fprint(w, index)
			return
		}
		if strings.HasPrefix(p, loc) {
			if body, ok := files[path.Clean("/srv/app/"+dir+"/"+strings.TrimPrefix(p, loc))]; ok {
				fmt.Fprint(w, body)
				return
			}
		}
		if fallback {
			fmt.Fprint(w, index)
			return
		}
		http.NotFound(w, r)
	})
}

func TestAliasTraversal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		h    http.Handler
		want string
	}{
		{"off-by-slash", fakeAlias("/static", "static", false), "[/static../ certain]"},
		{"off-by-slash, the directory renamed", fakeAlias("/assets", "static", false), "[/assets../ certain]"},
		{"off-by-slash, the directory's name unguessable", fakeAlias("/cdn", "zx-build-7", false), "[/cdn../ firm]"},
		{"trailing slash", fakeAlias("/static/", "static", false), "[]"},
		{"fallback to the index", fakeAlias("/static/", "static", true), "[]"},
		{"a route that ignores its slug", slugRoute(), "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.h)
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, AliasTraversal{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleAliasTraversal {
					got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Confidence.String())
				}
			}
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got %v, want %s", got, tt.want)
			}
		})
	}
}
