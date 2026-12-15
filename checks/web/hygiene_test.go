package web_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

func TestCookiePrefixAndDomain(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "__Host-pref=1; Path=/app; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "__Secure-id=1; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "__Host-ok=1; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "sessionid=abc; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "theme=dark; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+f.Key] = f.Evidence.Data["problems"] + f.Evidence.Data["domain"]
	}
	want := map[string]string{
		"http.cookies.prefix-invalid __Host-pref": "Path is not /",
		"http.cookies.prefix-invalid __Secure-id": "no Secure attribute",
		"http.cookies.secure.missing __Secure-id": "",
		"http.cookies.domain-broad sessionid":     "example.com",
		"http.cookies.prefix-missing sessionid":   "", // a session cookie, unprefixed
		"http.cookies.prefix-missing-other other": "", // theme, listed
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (present %v), want %q", k, g, ok, v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings: %v", got)
	}
}

func TestCSRF(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sameSite string
		want     int
	}{{"", 1}, {"; SameSite=Lax", 0}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "PHPSESSID=abc; Path=/; HttpOnly"+tc.sameSite)
			fmt.Fprint(w, `<html><form method="post" action="/profile"><input name="email"><button>Save</button></form>
<form method="post" action="/settings"><input type="hidden" name="csrf_token" value="x"><input name="tz"></form>
<form method="post" action="/notes"><input type="hidden" name="k" value="d9f8a7b6c5e4d3c2b1a0f9e8d7c6b5a4"><input name="n"></form>
<form method="get" action="/search"><input name="q"></form>
<form method="post" action="/find"><input name="query"></form>
<form method="post" action="/login"><input name="user"><input type="password" name="pw"></form></html>`)
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, web.CSRF{})
		f := enginetest.Find(rep, "http.csrf.missing-token")
		if len(f) != tc.want || (len(f) == 1 && (!strings.HasSuffix(f[0].Location.URL, "/profile") || f[0].Evidence.Data["forms"] != "1")) {
			t.Errorf("SameSite %q: %v", tc.sameSite, enginetest.RuleIDs(rep))
		}
		srv.Close()
	}
}

// TestCSRFScriptCookie: a session cookie a script set (Juice Shop's token:
// no Set-Cookie shows it), without SameSite as the browser holds it.
func TestCSRFScriptCookie(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sameSite string
		want     int
	}{{"", 1}, {"Strict", 0}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `<html><form method="post" action="/profile"><input name="username"><button>Save</button></form></html>`)
		})
		srv := httptest.NewServer(mux)
		seed := enginetest.Seed{Session: &facts.SessionInfo{User: "u", SameSite: map[string]string{"token": tc.sameSite}}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, seed, web.CSRF{})
		if f := enginetest.Find(rep, "http.csrf.missing-token"); len(f) != tc.want {
			t.Errorf("SameSite %q: %v", tc.sameSite, enginetest.RuleIDs(rep))
		}
		srv.Close()
	}
}

func TestCachePoisoning(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	cache := map[string]string{}
	page := func(r *http.Request) string {
		host := r.Host
		if f := r.Header.Get("X-Forwarded-Host"); f != "" {
			host = f
		}
		return fmt.Sprintf(`<html><script src="https://%s/static/app.js"></script></html>`, html.EscapeString(host))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/news">news</a> <a href="/live">live</a></html>`)
	})
	// Cached by URL, without the header in the key.
	mux.HandleFunc("/news", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, hit := cache[r.URL.String()]
		if !hit {
			body = page(r)
			cache[r.URL.String()] = body
		}
		w.Header().Set("X-Cache", map[bool]string{true: "HIT", false: "MISS"}[hit])
		fmt.Fprint(w, body)
	})
	// Reflects the header, but nothing caches it.
	mux.HandleFunc("/live", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, page(r)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, web.CachePoisoning{})
	f := enginetest.Find(rep, "http.cache-poisoning")
	if len(f) != 1 || !strings.HasSuffix(f[0].Location.URL, "/news") || f[0].Evidence.Data["x-cache"] != "HIT" ||
		f[0].Evidence.Data["header"] != "X-Forwarded-Host" {
		t.Errorf("findings: %+v", f)
	}
	// Only the scanner's own cache-busted URLs were poisoned.
	for k, body := range cache {
		if strings.Contains(body, ".example.net") && !strings.Contains(k, "ywcb=") {
			t.Errorf("a real page was poisoned: %s", k)
		}
	}
}
