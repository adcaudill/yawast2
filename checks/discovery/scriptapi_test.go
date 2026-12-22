package discovery

import (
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

// TestScriptAPI: a single-page app whose runtime loads its API client in
// a chunk, named in the runtime's chunk map; the client builds its calls
// from route helpers. The calls that only read are fetched: one answers
// (an administrator's config), one is the app's shell (served for any
// path), one fills in the id a linked page shows. A GET whose path says it
// changes something, and the calls that write, aren't sent; all are
// listed.
func TestScriptAPI(t *testing.T) {
	t.Parallel()
	shell := `<html><head><script src="/static/main.1a2b3c.js"></script></head><body><div id="root"></div>` +
		`<a href="/api/v1/users/4f9c2a7e1b3d5c6a8e0f1a2b">me</a></body></html>`
	runtime := `n.p="/static/";n.u=e=>e+"."+{7:"aa11bb22cc33dd44ee55",9:"ff66aa77bb88cc99dd00",12:"0123456789abcdef0123"}[e]+".js";`
	client := `class Api{constructor(){c(this,"urlVersion","/api/v1")}` +
		`getBaseRoute(){return"".concat(this.urlVersion)}getUserRoute(t){return"".concat(this.getBaseRoute(),"/users/").concat(t)}` +
		`getConfig(){return this.doFetch("".concat(this.getBaseRoute(),"/config"),{method:"get"})}` +
		`getStats(){return this.doFetch("".concat(this.getBaseRoute(),"/admin/stats"),{method:"get"})}` +
		`getStatus(t){return this.doFetch("".concat(this.getUserRoute(t),"/status"),{method:"get"})}` +
		`purge(){return this.doFetch("".concat(this.getBaseRoute(),"/cache/delete"),{method:"get"})}` +
		`flush(){return this.doFetch("".concat(this.getBaseRoute(),"/cache/flushall"),{method:"get"})}` +
		`testConn(){return this.doFetch("".concat(this.getBaseRoute(),"/search/test_connection"),{method:"get"})}` +
		`createUser(t){return this.doFetch("".concat(this.getBaseRoute(),"/users"),{method:"post",body:t})}` +
		`deleteUser(t){return this.doFetch("".concat(this.getUserRoute(t)),{method:"delete"})}}`
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/static/main.1a2b3c.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(runtime))
		case "/static/9.ff66aa77bb88cc99dd00.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(client))
		case "/static/7.aa11bb22cc33dd44ee55.js", "/static/12.0123456789abcdef0123.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`console.log("chunk")`))
		case "/api/v1/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"SiteName":"x","EnableSignUp":true,"SMTPServer":"mail.internal"}`))
		case "/api/v1/users/4f9c2a7e1b3d5c6a8e0f1a2b":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"4f9c2a7e1b3d5c6a8e0f1a2b","username":"scan"}`))
		case "/api/v1/users/4f9c2a7e1b3d5c6a8e0f1a2b/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"online","last_activity":1700000000}`))
		default:
			// The app's shell, for any path.
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(shell))
		}
	}))
	defer srv.Close()
	var pages, points []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 10, MaxDepth: 2}, ScriptAPI{},
		capture{pages: &pages, points: &points})
	has := func(p string) bool {
		return slices.ContainsFunc(pages, func(u string) bool { return strings.HasSuffix(u, p) })
	}
	if !has("/api/v1/config") || !has("/api/v1/users/4f9c2a7e1b3d5c6a8e0f1a2b/status") {
		t.Errorf("the endpoints that answer aren't pages: %v", pages)
	}
	if has("/api/v1/admin/stats") {
		t.Errorf("the app's shell, served for any path, was taken for a page")
	}
	mu.Lock()
	for _, s := range sent {
		if strings.Contains(s, "/cache/") || strings.Contains(s, "test_connection") || !strings.HasPrefix(s, "GET ") {
			t.Errorf("sent %s", s)
		}
	}
	mu.Unlock()
	obs := enginetest.Observations(rep, "api.script-calls")
	if len(obs) != 1 {
		t.Fatalf("observations: %d", len(obs))
	}
	for _, want := range []string{"POST /api/v1/users", "DELETE /api/v1/users/{p}", "GET /api/v1/config (200)"} {
		if !slices.Contains(obs[0].Items, want) {
			t.Errorf("missing %q in %v", want, obs[0].Items)
		}
	}
}
