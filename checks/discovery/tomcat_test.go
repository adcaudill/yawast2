package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

func tomcatPage(status int, version string) string {
	return fmt.Sprintf(`<!doctype html><html><head><title>HTTP Status %d</title></head><body><h1>HTTP Status %d</h1>`+
		`<hr class="line" /><h3>Apache Tomcat/%s</h3></body></html>`, status, status, version)
}

// errorPagesCheck records facts.ErrorPages for assertions.
type errorPagesCheck struct{ n *int }

func (errorPagesCheck) Meta() engine.Meta {
	return engine.Meta{ID: "test.error-pages", Name: "t", Description: "t", Phase: engine.PhaseAnalysis}
}

func (c errorPagesCheck) Run(_ context.Context, env *engine.Env) error {
	*c.n = len(engine.Slice(env.KB, facts.ErrorPages))
	return nil
}

func TestTomcatVersion(t *testing.T) {
	t.Parallel()
	// Custom 404s hide Tomcat; an unknown verb and an unsatisfiable Accept
	// header reach its default error pages.
	site := func(verb, accept bool, posts *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost:
				posts.Add(1)
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, tomcatPage(405, "9.0.31"))
			case r.Method != http.MethodGet && verb:
				w.WriteHeader(http.StatusNotImplemented)
				fmt.Fprint(w, tomcatPage(501, "9.0.31"))
			case r.Header.Get("Accept") == "application/pkcs8" && accept:
				w.WriteHeader(http.StatusNotAcceptable)
				fmt.Fprint(w, tomcatPage(406, "9.0.31"))
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html>home</html>")
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<html>Sorry, no such page.</html>")
			}
		})
	}
	for _, tt := range []struct {
		name         string
		verb, accept bool
		probe        string
	}{
		{"unknown verb", true, true, "unknown verb"},
		{"406 only", false, true, "unacceptable Accept"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewServer(site(tt.verb, tt.accept, &posts))
			defer srv.Close()
			var errPages int
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TomcatVersion{}, errorPagesCheck{&errPages})
			got := enginetest.Find(rep, ruleErrorVersion)
			if len(got) != 1 || got[0].Evidence.Highlight != "Apache Tomcat/9.0.31" || got[0].Evidence.Data["probe"] != tt.probe {
				t.Fatalf("findings: %+v", got)
			}
			if errPages < 2 {
				t.Errorf("error pages published: %d", errPages)
			}
			if posts.Load() != 0 {
				t.Errorf("POST sent at --level safe")
			}
		})
	}

	// At intrusive level the POST probe runs too.
	var posts atomic.Int32
	srv := httptest.NewServer(site(false, false, &posts))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, TomcatVersion{})
	if got := enginetest.Find(rep, ruleErrorVersion); len(got) != 1 || got[0].Evidence.Data["probe"] != "POST to root" || posts.Load() != 1 {
		t.Errorf("POST probe: %+v, %d posts", got, posts.Load())
	}
}
