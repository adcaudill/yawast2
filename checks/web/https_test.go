package web

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// httpsSites starts a plain and a TLS server on 127.0.0.1 and makes their
// ports the defaults for the HTTPS check.
func httpsSites(t *testing.T, plain, secure http.Handler) (plainURL, secureURL string) {
	t.Helper()
	p := httptest.NewServer(plain)
	t.Cleanup(p.Close)
	pu, _ := url.Parse(p.URL)
	secureURL, sPort := "", closedPort(t)
	if secure != nil {
		s := httptest.NewTLSServer(secure)
		t.Cleanup(s.Close)
		su, _ := url.Parse(s.URL)
		secureURL, sPort = s.URL+"/", su.Port()
	}
	prevP, prevS := plainPort, securePort
	plainPort, securePort = pu.Port(), sPort
	t.Cleanup(func() { plainPort, securePort = prevP, prevS })
	return p.URL + "/", secureURL
}

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	return port
}

func ok(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") }

func TestHTTPS(t *testing.T) {
	t.Parallel()
	t.Run("plain HTTP serves content", func(t *testing.T) {
		_, secure := httpsSites(t, http.HandlerFunc(ok), http.HandlerFunc(ok))
		rep := enginetest.Run(t, secure, engine.Passive, HTTPS{})
		if f := enginetest.Find(rep, ruleNoHTTPSRedirect); len(f) != 1 || f[0].Evidence.Data["status"] != "200" {
			t.Errorf("findings: %v", enginetest.RuleIDs(rep))
		}
	})

	t.Run("redirected to HTTPS", func(t *testing.T) {
		var secure string
		plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, secure, http.StatusMovedPermanently) })
		_, secure = httpsSites(t, plain, http.HandlerFunc(ok))
		if rep := enginetest.Run(t, secure, engine.Passive, HTTPS{}); len(rep.Findings) != 0 {
			t.Errorf("findings: %v", enginetest.RuleIDs(rep))
		}
	})

	t.Run("redirected only within plain HTTP", func(t *testing.T) {
		plain := http.NewServeMux()
		plain.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/en/", http.StatusFound) })
		plain.HandleFunc("/en/", ok)
		_, secure := httpsSites(t, plain, http.HandlerFunc(ok))
		rep := enginetest.Run(t, secure, engine.Passive, HTTPS{})
		f := enginetest.Find(rep, ruleNoHTTPSRedirect)
		if len(f) != 1 || f[0].Evidence.Data["redirects"] == "" {
			t.Errorf("findings: %+v", f)
		}
	})

	t.Run("plain HTTP refused or an error", func(t *testing.T) {
		_, secure := httpsSites(t, http.NotFoundHandler(), http.HandlerFunc(ok))
		if rep := enginetest.Run(t, secure, engine.Passive, HTTPS{}); len(rep.Findings) != 0 {
			t.Errorf("findings: %v", enginetest.RuleIDs(rep))
		}
	})

	t.Run("no HTTPS", func(t *testing.T) {
		plain, _ := httpsSites(t, http.HandlerFunc(ok), nil)
		rep := enginetest.Run(t, plain, engine.Passive, HTTPS{})
		if got := enginetest.RuleIDs(rep); len(got) != 1 || got[0] != ruleNoHTTPS {
			t.Errorf("findings: %v", got)
		}
	})

	t.Run("http target with HTTPS available", func(t *testing.T) {
		plain, _ := httpsSites(t, http.HandlerFunc(ok), http.HandlerFunc(ok))
		rep := enginetest.Run(t, plain, engine.Passive, HTTPS{})
		if got := enginetest.RuleIDs(rep); len(got) != 1 || got[0] != ruleNoHTTPSRedirect {
			t.Errorf("findings: %v", got)
		}
	})

	t.Run("other ports are not judged", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(ok))
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Passive, HTTPS{})
		if len(rep.Findings) != 0 || len(rep.Checks[0].Notes) != 1 {
			t.Errorf("findings %v, notes %v", enginetest.RuleIDs(rep), rep.Checks[0].Notes)
		}
	})
}

func TestHSTSProblem(t *testing.T) {
	t.Parallel()
	for in, bad := range map[string]bool{"": true, "abc": true, "0": true, "86400": true, "15552000": false, "31536000": false} {
		if got := hstsProblem(in) != ""; got != bad {
			t.Errorf("hstsProblem(%q) = %q", in, hstsProblem(in))
		}
	}
}

// TestHTTPSAPI: an API endpoint whose plain-HTTP twin redirects to HTTPS is
// reported; one refused over plain HTTP isn't. (Not parallel: it sets the
// HTTPS check's ports.)
func TestHTTPSAPI(t *testing.T) { //nolint:paralleltest // sets plainPort and securePort
	secureH := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/me" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"name":"ann"}`)
			return
		}
		fmt.Fprint(w, `<html><body><a href="/api/me">me</a></body></html>`)
	})
	for _, c := range []struct {
		name  string
		plain http.HandlerFunc
		want  int
	}{
		{"redirects", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
		}, 1},
		{"refuses", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "use HTTPS", http.StatusForbidden) }, 0},
	} {
		_, secure := httpsSites(t, c.plain, secureH)
		rep := enginetest.Run(t, secure, engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, HTTPSAPI{})
		if fs := enginetest.Find(rep, ruleAPIRedirect); len(fs) != c.want {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
}
