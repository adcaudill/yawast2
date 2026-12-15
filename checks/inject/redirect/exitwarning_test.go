package redirect_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/redirect"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// A site's links out: /out redirects at once, /go by a meta refresh,
// /leave shows a page naming the destination, and /login?next= and an
// OAuth authorization request stay out of it.
func TestExitWarning(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Links</h1>`+
			`<a href="/out?url=https://partner.example/">Partner</a> `+
			`<a href="/go?to=https://docs.example/guide">Docs</a> `+
			`<a href="/leave?url=https://forum.example/">Forum</a> `+
			`<a href="/login?next=/account">Sign in</a> `+
			`<a href="/authorize?client_id=x&redirect_uri=https://app.example/cb&response_type=code">Connect</a>`)
	})
	mux.HandleFunc("GET /out", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("url"), http.StatusFound)
	})
	mux.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<meta http-equiv="refresh" content="0; url=`+r.URL.Query().Get("to")+`">`)
	})
	mux.HandleFunc("GET /leave", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>You are leaving this site</h1><p>Continue to <a href="`+r.URL.Query().Get("url")+`">`+r.URL.Query().Get("url")+`</a>, or <a href="/">go back</a>.</p>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, `<form><input name="u"></form>`) })
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?code=abc", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{}, recon.Root{}, discovery.Crawl{MaxPages: 10}, redirect.ExitWarning{})
	var got []string
	for _, f := range enginetest.Find(rep, "http.redirect.no-exit-warning") {
		got = append(got, f.Key+" "+f.Evidence.Data["how"])
	}
	sort.Strings(got)
	if want := "/go meta refresh,/out Location header"; strings.Join(got, ",") != want {
		t.Errorf("findings %q, want %q", strings.Join(got, ","), want)
	}
}
