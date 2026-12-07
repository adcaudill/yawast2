package redirect_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/redirect"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// sameSite accepts only relative paths, rejecting "//host" and "/\host".
func sameSite(v string) string {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, `/\`) {
		return "/"
	}
	return v
}

// prefixCheck is a common broken validation: the URL must start with the
// site's own origin, which "https://site@evil/" and "https://site.evil/" pass.
func prefixCheck(site string) func(string) string {
	return func(v string) string {
		if strings.HasPrefix(v, site) || strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && !strings.HasPrefix(v, `/\`) {
			return v
		}
		return "/"
	}
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	var site string
	type handler struct {
		path, param string
		respond     func(w http.ResponseWriter, r *http.Request, v string)
	}
	location := func(filter func(string) string) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, v string) {
			http.Redirect(w, r, filter(v), http.StatusFound)
		}
	}
	raw := func(w http.ResponseWriter, _ *http.Request, v string) { // no path cleaning, as many frameworks
		w.Header().Set("Location", v)
		w.WriteHeader(http.StatusFound)
	}
	handlers := []handler{
		{"/go", "url", raw},
		{"/login", "next", location(sameSite)},
		{"/out", "to", func(w http.ResponseWriter, _ *http.Request, v string) {
			fmt.Fprintf(w, `<html><head><meta http-equiv="refresh" content="0; url=%s"></head></html>`, html.EscapeString(v))
		}},
		{"/refresh", "q", func(w http.ResponseWriter, _ *http.Request, v string) { // no url=, and a bare "/" value
			fmt.Fprintf(w, `<html><head><meta http-equiv=refresh content="0;%s"></head></html>`, html.EscapeString(v))
		}},
		{"/js", "dest", func(w http.ResponseWriter, _ *http.Request, v string) {
			fmt.Fprintf(w, `<html><script>window.location.href = "%s";</script></html>`, strings.ReplaceAll(v, `"`, `\"`)) //nolint:gosec // a deliberately vulnerable test page
		}},
		{"/prefix", "return_url", func(w http.ResponseWriter, r *http.Request, v string) { raw(w, r, prefixCheck(site)(v)) }},
		{"/protocol-relative", "r", func(w http.ResponseWriter, r *http.Request, v string) {
			if strings.HasPrefix(v, "http") { // blocks absolute URLs only
				v = "/"
			}
			raw(w, r, v)
		}},
		{"/echo", "url", func(w http.ResponseWriter, _ *http.Request, v string) { // reflected, not a redirect
			fmt.Fprintf(w, `<html><a href="%s">continue</a></html>`, html.EscapeString(v))
		}},
		{"/search", "q", raw}, // not a redirect-like name or value: tested with the plain URL only
	}
	var links []string
	for _, h := range handlers {
		h := h
		value := "/home"
		if h.path == "/refresh" {
			value = "/"
		}
		links = append(links, fmt.Sprintf(`<a href="%s?%s=%s">x</a>`, h.path, h.param, url.QueryEscape(value)))
		mux.HandleFunc(h.path, func(w http.ResponseWriter, r *http.Request) { h.respond(w, r, r.URL.Query().Get(h.param)) })
	}
	links[len(links)-1] = `<a href="/search?q=shoes">x</a>`
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Join(links, "\n")) })
	srv := httptest.NewServer(mux)
	site = srv.URL
	return srv
}

func TestOpenRedirect(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, redirect.Check{})
	want := map[string]string{
		"/go": "Location header", "/out": "meta refresh", "/refresh": "meta refresh", "/js": "script", "/prefix": "Location header", "/protocol-relative": "Location header",
		"/search": "Location header", // any parameter, as yawast-ng tested
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[path] = f.Evidence.Data["redirect"]
		if f.Evidence.Payload == "" || f.Evidence.Highlight == "" {
			t.Errorf("%s: missing evidence", path)
		}
	}
	for path, how := range want {
		if got[path] != how {
			t.Errorf("%s: %q, want %q", path, got[path], how)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("false positive: %s", path)
		}
	}
}
