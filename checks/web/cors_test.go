package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// corsServer allows, with credentials, the origins allow accepts.
func corsServer(allow func(origin, host string) bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/api">api</a>`))
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")
		if o := r.Header.Get("Origin"); o != "" && allow(o, host) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"user":"guest"}`)
	})
	return mux
}

// corsFindings scans h at host (127.0.0.1 or localhost) and returns the
// CORS findings on /api, as rule: what was allowed.
func corsFindings(t *testing.T, h http.Handler, tls bool, host string) map[string]string {
	t.Helper()
	srv := httptest.NewServer(h)
	if tls {
		srv.Close()
		srv = httptest.NewTLSServer(h)
	}
	t.Cleanup(srv.Close)
	target := strings.Replace(srv.URL, "127.0.0.1", host, 1) + "/"
	rep := enginetest.Run(t, target, engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, CORS{})
	out := map[string]string{}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.Location.URL, "/api") {
			out[f.RuleID] = f.Evidence.Data["allowed"]
		}
	}
	return out
}

func TestCORSLookAlikes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		host  string
		tls   bool
		allow func(o, host string) bool
		want  map[string]string
	}{
		{"prefix", "127.0.0.1", false, func(o, host string) bool { return strings.HasPrefix(o, "https://"+host) },
			map[string]string{ruleCORSReflected: "the site's name followed by another domain (an allow-list checked by prefix)"}},
		{"suffix", "localhost", false, strings.HasSuffix,
			map[string]string{ruleCORSReflected: "another domain ending in the site's (an allow-list checked by suffix)"}},
		{"subdomains unanchored", "localhost", false, func(o, host string) bool {
			return regexp.MustCompile(`^https://.*\.` + host).MatchString(o) // re.match: anchored at the start only
		}, map[string]string{ruleCORSReflected: "a subdomain's name followed by another domain (a subdomain pattern not anchored at the end)"}},
		{"subdomains", "localhost", false, func(o, host string) bool {
			u, err := url.Parse(o)
			return err == nil && u.Scheme == "https" && strings.HasSuffix(u.Hostname(), "."+host)
		}, map[string]string{ruleCORSSubdomain: "any subdomain"}},
		{"http origin", "127.0.0.1", true, func(o, host string) bool {
			u, err := url.Parse(o)
			return err == nil && u.Hostname() == host // any scheme
		}, map[string]string{ruleCORSInsecure: "the site over http://"}},
		{"subdomains and http", "localhost", true, func(o, host string) bool {
			u, err := url.Parse(o)
			return err == nil && (u.Hostname() == host || strings.HasSuffix(u.Hostname(), "."+host))
		}, map[string]string{ruleCORSSubdomain: "any subdomain", ruleCORSInsecure: "the site over http://"}},
		// Exact allow-lists: nothing.
		{"exact", "localhost", true, func(o, host string) bool { return o == "https://app."+host }, map[string]string{}},
		{"site and www", "localhost", false, func(o, host string) bool {
			return o == "https://"+host || o == "https://www."+host
		}, map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := corsFindings(t, corsServer(c.allow), c.tls, c.host)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestCORSPrivateNetwork: a site answering a foreign origin's private
// network preflight with Access-Control-Allow-Private-Network: true
// (Flask-CORS's default before 5.0.0, CVE-2024-6221) is reported; one
// answering false isn't.
func TestCORSPrivateNetwork(t *testing.T) {
	for _, allow := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o)
			}
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", fmt.Sprint(allow))
				return
			}
			fmt.Fprint(w, "<html><body>devices</body></html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CORS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCORSPrivate)) == 1; got != allow {
			t.Errorf("allowed %v: found %v", allow, got)
		}
	}
}

// TestCORSWildcardCookie: a server answering "*" with credentials to a
// request without a cookie, and reflecting the origin to one with a cookie
// (Starlette's CORSMiddleware with allow_origins=["*"] and
// allow_credentials=True), is reported; one answering "*" either way isn't.
func TestCORSWildcardCookie(t *testing.T) {
	t.Parallel()
	for _, reflects := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.Handle("/{$}", page(`<a href="/api">api</a>`))
		mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
			if o := r.Header.Get("Origin"); o != "" {
				allow := "*"
				if reflects && r.Header.Get("Cookie") != "" {
					allow = o
				}
				w.Header().Set("Access-Control-Allow-Origin", allow)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			fmt.Fprint(w, `{"user":"guest"}`)
		})
		got := corsFindings(t, mux, false, "127.0.0.1")
		if _, ok := got[ruleCORSReflected]; ok != reflects {
			t.Errorf("reflects %v: %v", reflects, got)
		}
	}
}

// TestCORSLangflow: Langflow's default CORS (a credentialed "*", the origin
// reflected to a request with a cookie) is reported naming CVE-2025-34291;
// the same answer from another server isn't tied to it.
func TestCORSLangflow(t *testing.T) {
	t.Parallel()
	for _, langflow := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.Handle("/{$}", page(`<a href="/api">api</a>`))
		if langflow {
			mux.HandleFunc("/api/v1/version", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"version":"1.8.1","main_version":"1.8.1","package":"Langflow"}`)
			})
		}
		mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
			if o := r.Header.Get("Origin"); o != "" {
				allow := "*"
				if r.Header.Get("Cookie") != "" {
					allow = o
				}
				w.Header().Set("Access-Control-Allow-Origin", allow)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			fmt.Fprint(w, `{"user":"guest"}`)
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, CORS{})
		srv.Close()
		var cves []string
		for _, f := range enginetest.Find(rep, ruleCORSReflected) {
			cves = append(cves, f.Evidence.Data["cve"])
		}
		want := "[]"
		if langflow {
			want = "[CVE-2025-34291]"
		}
		if len(cves) == 0 {
			t.Fatalf("langflow %v: nothing reported", langflow)
		}
		got := "[]"
		if cves[0] != "" {
			got = "[" + cves[0] + "]"
		}
		if got != want {
			t.Errorf("langflow %v: %v, want %s", langflow, cves, want)
		}
	}
}
