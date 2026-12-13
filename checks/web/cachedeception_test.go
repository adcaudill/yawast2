package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeWCD is a site behind a cache. The origin's / sets a sid cookie and
// links to /account, which greets the visitor by name. origin decides how
// it reads paths: "spring" (stops at ";"), "pathinfo" (/account/anything
// is /account), "normalize" (decodes %2f and resolves "../"), or "strict".
// The cache stores what rule matches: "ext" (a static extension) or "dir"
// (under /static/), on the raw path, or on the decoded and resolved one
// when normalize is set; with honor, it doesn't store no-store responses,
// which the origin sends when noStore is set.
type fakeWCD struct {
	origin, rule     string
	normalize, honor bool
	noStore          bool
}

type cached struct {
	header http.Header
	body   string
}

func (f fakeWCD) handler() http.Handler {
	var mu sync.Mutex
	store := map[string]cached{}
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		p := raw
		switch f.origin {
		case "spring":
			p, _, _ = strings.Cut(p, ";")
		case "pathinfo":
			if strings.HasPrefix(p, "/account/") {
				p = "/account"
			}
		case "normalize":
			if d, err := url.PathUnescape(p); err == nil {
				p = path.Clean(d)
			}
		}
		switch p {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s3ss10nabcdef", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/static/app.css"></head><body><a href="/account">Account</a></body></html>`)
		case "/account":
			if f.noStore {
				w.Header().Set("Cache-Control", "no-store")
			}
			name := "a guest"
			if c, err := r.Cookie("sid"); err == nil {
				name = "visitor-" + c.Value[:6] + " (balance 1234.56)"
			}
			fmt.Fprintf(w, "<html><body><h1>Your account</h1><p>Signed in as %s</p></body></html>", name)
		case "/static/app.css":
			fmt.Fprint(w, "body { color: #333 }")
		default:
			http.NotFound(w, r)
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		m := raw
		if f.normalize {
			if d, err := url.PathUnescape(m); err == nil {
				m = path.Clean(d)
			}
		}
		stores := (f.rule == "ext" && wcdStatic.MatchString(m)) || (f.rule == "dir" && strings.HasPrefix(m, "/static/"))
		key := r.RequestURI
		mu.Lock()
		c, ok := store[key]
		mu.Unlock()
		if stores && ok {
			for k, v := range c.header {
				w.Header()[k] = v
			}
			w.Header().Set("X-Cache", "HIT")
			fmt.Fprint(w, c.body)
			return
		}
		rec := httptest.NewRecorder()
		origin.ServeHTTP(rec, r)
		cc := rec.Header().Get("Cache-Control")
		if stores && rec.Code == http.StatusOK && (!f.honor || !strings.Contains(cc, "no-store")) {
			mu.Lock()
			store[key] = cached{header: rec.Header().Clone(), body: rec.Body.String()}
			mu.Unlock()
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		if stores {
			w.Header().Set("X-Cache", "MISS")
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func TestCacheDeception(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		site fakeWCD
		want string
	}{
		{"extension rule, Spring's ;", fakeWCD{origin: "spring", rule: "ext"}, `[/account;yw*.css delimiter: the application stops reading the path at ";"]`},
		{"extension rule, PATH_INFO", fakeWCD{origin: "pathinfo", rule: "ext"}, "[/account/yw*.css path mapping: the application ignores what follows the page's path]"},
		{"directory rule, the origin normalizes", fakeWCD{origin: "normalize", rule: "dir"}, `[/static/yw*/..%2f..%2faccount normalization: the application resolves an encoded "../" (..%2f) the cache leaves alone, under a cached directory (/static/)]`},
		{"directory rule, the cache normalizes", fakeWCD{origin: "spring", rule: "dir", normalize: true}, `[/account;%2f%2e%2e%2fstatic/yw* normalization: the cache resolves an encoded "/../" to a cached directory (/static/), the application stops at ";"]`},
		{"no-store honored", fakeWCD{origin: "spring", rule: "ext", honor: true, noStore: true}, "[]"},
		{"strict origin", fakeWCD{origin: "strict", rule: "ext"}, "[]"},
		{"no cache", fakeWCD{origin: "spring"}, "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.site.handler())
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, CacheDeception{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID != ruleCacheDeception {
					continue
				}
				p := f.Evidence.Payload
				if i := strings.Index(p, "yw"); i >= 0 {
					p = p[:i+2] + "*" + p[i+10:]
				}
				got = append(got, p+" "+f.Evidence.Data["technique"])
				if !strings.Contains(f.Evidence.Response.Body, "visitor-s3ss10") || f.Evidence.Request.Headers["Cookie"] != nil {
					t.Errorf("evidence: %+v", f.Evidence)
				}
			}
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got  %v\nwant %s", got, tt.want)
			}
		})
	}
}
