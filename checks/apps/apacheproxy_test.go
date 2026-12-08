package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeProxy is Apache httpd reverse-proxying prefix to a backend (pages,
// anything else 404), serving its own front page otherwise. Vulnerable,
// a query of "unix:", a socket path of at least 4,093 characters, "|", and
// a URL makes it ask the backend for that URL's path (as it does reusing a
// pooled connection). short counts "unix:" queries with a shorter path: the
// form that breaks real servers.
func fakeProxy(prefix string, vulnerable bool, short *atomic.Int32) http.Handler {
	backend := map[string]string{"/": `<html><body><h1>Backend app</h1><a href="/api/status">status</a></body></html>`, "/api/status": `{"status":"ok"}`}
	front := `<html><body><h1>Front</h1><a href="/api/status">status</a></body></html>`
	uds := regexp.MustCompile(`^unix:([^|]*)\|(.+)$`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.48 (Unix)")
		p := r.URL.Path
		if !strings.HasPrefix(p, prefix) {
			if p == "/" {
				fmt.Fprint(w, front)
				return
			}
			http.NotFound(w, r)
			return
		}
		if m := uds.FindStringSubmatch(r.URL.RawQuery); m != nil {
			if len(m[1]) < 4093 {
				short.Add(1)
			} else if u, err := url.Parse(m[2]); vulnerable && err == nil {
				p = u.Path
			}
		}
		body, ok := backend[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	})
}

func TestApacheProxySSRF(t *testing.T) {
	tests := []struct {
		name, prefix string
		vulnerable   bool
		want         string
	}{
		{"the whole site proxied", "/", true, "[/ /api/status]"},
		{"one prefix proxied", "/api/", true, "[/api/status /api/yw]"},
		{"fixed", "/", false, "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var short atomic.Int32
			srv := httptest.NewServer(fakeProxy(tt.prefix, tt.vulnerable, &short))
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, ApacheProxySSRF{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleApacheProxySSRF {
					req := strings.TrimPrefix(f.Evidence.Data["requested"], srv.URL)
					if i := strings.Index(req, "/yw"); i >= 0 {
						req = req[:i+3] // the random name
					}
					got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL), req)
				}
			}
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got %v, want %s", got, tt.want)
			}
			if n := short.Load(); n != 0 {
				t.Errorf("%d requests with a short unix: path", n)
			}
		})
	}
}
