package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// viteApp serves a dev server's page and client, and the virtual module as
// Vite 6.4.5 (vulnerable) or 6.4.6 (fixed) writes it, under base.
func viteApp(base string, vulnerable bool) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/" || p == base:
			fmt.Fprintf(w, `<html><head><script type="module" src="%s@vite/client"></script></head><body>app</body></html>`, base)
		case p == base+"@vite/client":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `console.debug("[vite] connecting..."); export const createHotContext = () => {};`)
		case strings.HasPrefix(p, base+"@id/__vite-browser-external:"):
			id, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), base+"@id/__vite-browser-external:"))
			w.Header().Set("Content-Type", "text/javascript")
			if vulnerable {
				fmt.Fprintf(w, "export default new Proxy({}, { get(_, key) { throw new Error(`Module \"%s\" has been externalized for browser compatibility.`) } })", id) //nolint:gosec // a test app: the flaw under test
			} else {
				fmt.Fprintf(w, "export default new Proxy({}, { get(_, key) { const path = %q; throw new Error(`Module \"${path}\" has been externalized for browser compatibility.`) } })", id) //nolint:gosec // a test app
			}
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux)
}

func TestViteExternal(t *testing.T) {
	for _, c := range []struct {
		name, base string
		vulnerable bool
	}{{"vulnerable", "/", true}, {"fixed", "/", false}, {"vulnerable under a base", "/app/", true}} {
		srv := viteApp(c.base, c.vulnerable)
		rep := enginetest.Run(t, srv.URL+c.base, engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteExternal{})
		f := enginetest.Find(rep, ruleViteExternal)
		if c.vulnerable != (len(f) == 1) {
			t.Errorf("%s: findings %v", c.name, enginetest.RuleIDs(rep))
		}
		if len(f) == 1 && !strings.HasPrefix(f[0].Location.URL, srv.URL+c.base+"@id/") {
			t.Errorf("%s: location %s", c.name, f[0].Location.URL)
		}
		srv.Close()
	}
}

// TestViteNotProbedElsewhere: a site that loads no Vite client isn't sent
// a request.
func TestViteNotProbedElsewhere(t *testing.T) {
	var probes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "@") {
			probes++
		}
		fmt.Fprint(w, `<html><body>plain site</body></html>`)
	}))
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteExternal{})
	if probes != 0 {
		t.Errorf("%d Vite probes on a plain site", probes)
	}
}
