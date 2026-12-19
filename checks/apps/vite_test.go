package apps

import (
	"encoding/json"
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
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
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
				fmt.Fprintf(w, "export default new Proxy({}, { get(_, key) { throw new Error(`Module \"%s\" has been externalized for browser compatibility.`) } })", id)
			} else {
				fmt.Fprintf(w, "export default new Proxy({}, { get(_, key) { const path = %q; throw new Error(`Module \"${path}\" has been externalized for browser compatibility.`) } })", id)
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

// viteFilesApp serves a dev server's page and client, its HMR WebSocket's
// fetchModule, and a denied /.env, as Vite 7.3.1 (vulnerable) or 7.3.2
// (fixed) answers them.
func viteFilesApp(vulnerable bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") == "websocket":
			if r.Header.Get("Origin") != "" {
				http.Error(w, "token required", http.StatusUnauthorized)
				return
			}
			c := httpxtest.WSUpgrade(w, r, "vite-hmr")
			if c == nil {
				return
			}
			_ = c.Send(`{"type":"connected"}`)
			msg, err := c.Read()
			if err != nil {
				return
			}
			var in struct {
				Data struct {
					ID   string `json:"id"`
					Data []any  `json:"data"`
				} `json:"data"`
			}
			_ = json.Unmarshal([]byte(msg), &in)
			reply := "response:" + strings.TrimPrefix(in.Data.ID, "send:")
			errMsg := "fetchModule is disabled in this environment"
			if vulnerable && len(in.Data.Data) > 0 {
				p, _ := in.Data.Data[0].(string)
				errMsg = "ENOENT: no such file or directory, open '" + strings.TrimSuffix(p, "?raw") + "'"
			}
			out, _ := json.Marshal(map[string]any{"type": "custom", "event": "vite:invoke",
				"data": map[string]any{"name": "fetchModule", "id": reply, "data": map[string]any{"error": map[string]string{"message": errMsg}}}})
			_ = c.Send(string(out))
			_, _ = c.Read()
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><head><script type="module" src="/@vite/client"></script></head><body>app</body></html>`)
		case r.URL.Path == "/@vite/client":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `console.debug("[vite] connecting..."); export const createHotContext = () => {};`)
		case r.URL.Path == "/.env":
			if vulnerable && r.URL.RawQuery != "" {
				w.Header().Set("Content-Type", "text/javascript")
				if r.Method != http.MethodHead {
					fmt.Fprint(w, `export default "LAB=1\n"`)
				}
				return
			}
			http.Error(w, "403 Restricted", http.StatusForbidden)
		default:
			fmt.Fprint(w, `<html><head><script type="module" src="/@vite/client"></script></head><body>app</body></html>`)
		}
	}))
}

func TestViteFiles(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		srv := viteFilesApp(vulnerable)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteFiles{})
		ws, deny := enginetest.Find(rep, ruleViteWSRead), enginetest.Find(rep, ruleViteDenyRead)
		if vulnerable != (len(ws) == 1) || vulnerable != (len(deny) == 1) {
			t.Errorf("vulnerable %v: findings %v", vulnerable, enginetest.RuleIDs(rep))
		}
		if len(deny) == 1 && (deny[0].Location.Method != http.MethodHead || strings.Contains(deny[0].Evidence.Response.Body, "LAB=1")) {
			t.Errorf("the .env's contents were fetched: %+v", deny[0].Evidence.Response)
		}
		srv.Close()
	}
}

// vite4App answers like Vite 4: a request that accepts text/html gets the
// app's page (its fallback), and 4.3.8 (vulnerable) serves the denied
// /.env at //.env.
func vite4App(vulnerable bool) *httptest.Server {
	page := `<html><head><script type="module" src="/@vite/client"></script></head><body>app</body></html>`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.env":
			http.Error(w, "403 Restricted", http.StatusForbidden)
		case r.URL.Path == "//.env" && vulnerable:
			if r.Method != http.MethodHead {
				fmt.Fprint(w, "LAB=1\n")
			}
		case strings.Contains(r.Header.Get("Accept"), "text/html"):
			fmt.Fprint(w, page)
		case r.URL.Path == "/@vite/client":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `console.debug("[vite] connecting..."); export const createHotContext = () => {};`)
		default:
			fmt.Fprint(w, page)
		}
	}))
}

func TestViteDoubledSlash(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		srv := vite4App(vulnerable)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteFiles{})
		f := enginetest.Find(rep, ruleViteDenyDoubled)
		if vulnerable != (len(f) == 1) {
			t.Errorf("vulnerable %v: findings %v", vulnerable, enginetest.RuleIDs(rep))
		}
		if len(f) == 1 && (!strings.HasSuffix(f[0].Location.URL, "//.env") || strings.Contains(f[0].Evidence.Response.Body, "LAB=1")) {
			t.Errorf("location %s, body %q", f[0].Location.URL, f[0].Evidence.Response.Body)
		}
		srv.Close()
	}
}

// viteFSApp is a Vite 6.2 dev server: /@fs/etc/passwd refused (403, its
// allow list /srv); raw serves it with ?raw?? (CVE-2025-30208), hash
// through /@fs/srv/#/.. (CVE-2025-32395).
func viteFSApp(raw, hash bool) *httptest.Server {
	page := `<html><head><script type="module" src="/@vite/client"></script></head><body>app</body></html>`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch uri := r.RequestURI; {
		case uri == "/@fs/etc/passwd?raw??" && raw:
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `export default "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1"`)
		case strings.HasPrefix(uri, "/@fs/srv/#/") && strings.HasSuffix(uri, "/etc/passwd") && hash:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/sh\n")
		case strings.HasPrefix(uri, "/@fs/"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<h1>403 Restricted</h1><p>The request url &quot;/etc/passwd&quot; is outside of Vite serving allow list.<br/><br/>- /srv<br/><br/>Refer to docs</p>`)
		case r.URL.Path == "/@vite/client":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `console.debug("[vite] connecting..."); export const createHotContext = () => {};`)
		default:
			fmt.Fprint(w, page)
		}
	}))
}

// viteInlineApp is viteFSApp that also serves /etc/passwd base64-encoded
// with ?import&?inline=1.wasm?init (CVE-2025-31125) and at
// /etc/passwd?.svg?.wasm?init (CVE-2025-31486).
func viteInlineApp(inline, svg bool) *httptest.Server {
	fs := viteFSApp(false, false)
	module := `export default "data:application/wasm;base64,cm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vc2gK"`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch uri := r.RequestURI; {
		case uri == "/@fs/etc/passwd?import&?inline=1.wasm?init" && inline,
			uri == "/etc/passwd?.svg?.wasm?init" && svg:
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, module)
		case uri == "/etc/passwd?.svg?.wasm?init":
			w.WriteHeader(http.StatusForbidden)
		default:
			fs.Config.Handler.ServeHTTP(w, r)
		}
	}))
}

// TestViteInline: CVE-2025-31125 and CVE-2025-31486, each found from the
// base64 data URL Vite serves, and neither on a fixed server.
func TestViteInline(t *testing.T) {
	for _, tt := range []struct {
		inline, svg bool
		want        string
	}{
		{true, true, "[" + ruleViteInline + " " + ruleViteSVG + "]"},
		{false, true, "[" + ruleViteSVG + "]"},
		{false, false, "[]"},
	} {
		srv := viteInlineApp(tt.inline, tt.svg)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteFiles{})
		srv.Close()
		var got []string
		for _, id := range enginetest.RuleIDs(rep) {
			if id == ruleViteInline || id == ruleViteSVG {
				got = append(got, id)
			}
		}
		if fmt.Sprint(got) != tt.want {
			t.Errorf("inline %v svg %v: %v, want %s", tt.inline, tt.svg, got, tt.want)
		}
	}
}

func TestViteFS(t *testing.T) {
	for _, tt := range []struct {
		raw, hash bool
		want      string
	}{
		{true, true, "[" + ruleViteRawQuery + " " + ruleViteHash + "]"},
		{false, true, "[" + ruleViteHash + "]"},
		{false, false, "[]"},
	} {
		srv := viteFSApp(tt.raw, tt.hash)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteFiles{})
		srv.Close()
		var got []string
		for _, id := range enginetest.RuleIDs(rep) {
			if id == ruleViteRawQuery || id == ruleViteHash {
				got = append(got, id)
			}
		}
		if fmt.Sprint(got) != tt.want {
			t.Errorf("raw %v hash %v: %v, want %s", tt.raw, tt.hash, got, tt.want)
		}
	}
}
