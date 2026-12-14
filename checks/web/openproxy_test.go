package web_test

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	examplePage   = "<html><head><title>Example Domain</title></head><body><h1>Example Domain</h1></body></html>"
	metadataIndex = "ami-id\nami-launch-index\nhostname\ninstance-id\nlocal-ipv4\n"
	ownPage       = "<html><head><title>Shop</title></head><body>Welcome</body></html>"
	cernPage      = "<html><body><h1>http://info.cern.ch - home of the first website</h1></body></html>"
)

// fakeFetch answers for a host and path as the internet would, without it:
// the example domain, AWS's metadata index, and, for an out-of-band host,
// a connection to the fake server.
func fakeFetch(oobSrv *oobtest.Server, host, path string, onlyOOB bool) (string, bool) {
	host = strings.TrimSuffix(host, ":80")
	switch {
	case host == "example.com" && !onlyOOB:
		return examplePage, true
	case host == "info.cern.ch" && !onlyOOB:
		return cernPage, true
	case host == "169.254.169.254" && path == "/latest/meta-data/" && !onlyOOB:
		return metadataIndex, true
	case oobSrv != nil && strings.Contains(host, "."+oobtest.TestDomain):
		oobSrv.HitAll(host, "dns", "192.0.2.40")
		oobSrv.HitAll(host, "http", "192.0.2.40:51000")
		return "ok", true
	}
	return "", false
}

// proxyServer is a server that forwards absolute-URL requests (when
// forward) and CONNECT tunnels (when tunnel), answering its own page
// otherwise.
func proxyServer(oobSrv *oobtest.Server, forward, tunnel, onlyOOB bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			if !tunnel {
				http.Error(w, "no", http.StatusMethodNotAllowed)
				return
			}
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = brw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
			_ = brw.Flush()
			req, err := http.ReadRequest(bufio.NewReader(brw))
			if err != nil {
				return
			}
			body, ok := fakeFetch(oobSrv, r.Host, req.URL.Path, onlyOOB)
			if !ok {
				body = "unreachable"
			}
			_, _ = fmt.Fprintf(brw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			_ = brw.Flush()
			return
		}
		if forward && r.URL.IsAbs() {
			if body, ok := fakeFetch(oobSrv, r.URL.Host, r.URL.Path, onlyOOB); ok {
				fmt.Fprint(w, body)
				return
			}
			http.Error(w, "Bad gateway", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, ownPage)
	}))
}

func TestOpenProxy(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                     string
		forward, tunnel, onlyOOB bool
		want                     []string
	}{
		{"forward", true, false, false, []string{"http.open-proxy absolute URL", "inject.ssrf.cloud-metadata open proxy"}},
		{"tunnel", false, true, false, []string{"http.open-proxy CONNECT tunnel", "inject.ssrf.cloud-metadata CONNECT tunnel"}},
		// Egress only to the out-of-band host: found by it alone.
		{"forward to the callback only", true, false, true, []string{"http.open-proxy out-of-band"}},
		{"tunnel to the callback only", false, true, true, []string{"http.open-proxy out-of-band"}},
		{"origin", false, false, false, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			oobSrv := oobtest.New()
			defer oobSrv.Close()
			srv := proxyServer(oobSrv, tt.forward, tt.tunnel, tt.onlyOOB)
			defer srv.Close()
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
				engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, web.OpenProxy{})
			var got []string
			for _, f := range rep.Findings {
				if f.Confidence != finding.ConfidenceCertain {
					t.Errorf("%s: %s", f.RuleID, f.Confidence)
				}
				got = append(got, f.RuleID+" "+f.Evidence.Data["technique"])
			}
			sort.Strings(got)
			sort.Strings(tt.want)
			if strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

// TestOpenProxyOwnPage: a server whose every page holds the example
// domain's text proves nothing by it.
func TestOpenProxyOwnPage(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, examplePage)
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.OpenProxy{}); len(rep.Findings) != 0 {
		t.Errorf("%+v", rep.Findings)
	}
}

func TestHostRouting(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		routes, onlyOOB bool
		want            string
	}{
		{true, false, "http.host-header.routing outside page Host|inject.ssrf.cloud-metadata Host header routing Host"},
		{true, true, "http.host-header.routing out-of-band Host"},
		{false, false, ""},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.routes {
				if body, ok := fakeFetch(oobSrv, r.Host, r.URL.Path, tt.onlyOOB); ok {
					fmt.Fprint(w, body)
					return
				}
			}
			fmt.Fprint(w, ownPage)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
			engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, web.HostRouting{})
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+" "+f.Evidence.Data["technique"]+" "+f.Location.Parameter)
		}
		sort.Strings(got)
		if strings.Join(got, "|") != tt.want {
			t.Errorf("%+v: got %q", tt, got)
		}
		srv.Close()
		oobSrv.Close()
	}
}

func TestHttpoxy(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := r.Header.Get("Proxy"); vulnerable && p != "" {
				oobSrv.HitAll(p, "dns", "192.0.2.41")
				oobSrv.HitAll(p, "http", "192.0.2.41:52000")
			}
			fmt.Fprint(w, ownPage)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
			engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, web.Httpoxy{})
		fs := enginetest.Find(rep, "http.httpoxy")
		if vulnerable && (len(fs) != 1 || fs[0].Confidence != finding.ConfidenceCertain || fs[0].Location.Parameter != "Proxy") {
			t.Errorf("vulnerable: %+v", fs)
		}
		if !vulnerable && len(fs) != 0 {
			t.Errorf("safe: %+v", fs)
		}
		srv.Close()
		oobSrv.Close()
	}
}

// TestProxyNoSession: without an out-of-band session, no request names an
// out-of-band host.
func TestProxyNoSession(t *testing.T) {
	t.Parallel()
	var oobHosts int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(r.Host+r.RequestURI+r.Header.Get("Proxy"), oobtest.TestDomain) {
			oobHosts++
		}
		fmt.Fprint(w, ownPage)
	}))
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Safe, web.OpenProxy{}, web.HostRouting{}, web.Httpoxy{})
	mu.Lock()
	defer mu.Unlock()
	if oobHosts != 0 {
		t.Errorf("%d requests named an out-of-band host", oobHosts)
	}
}

// TestSharedEdge: a CDN edge that serves example.com (routing by host to
// its own customers) but fetches nothing else is neither an open proxy
// nor routing-based SSRF.
func TestSharedEdge(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if r.URL.IsAbs() {
			host = r.URL.Host
		}
		if host == "example.com" {
			fmt.Fprint(w, examplePage)
			return
		}
		fmt.Fprint(w, ownPage)
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.OpenProxy{}, web.HostRouting{}); len(rep.Findings) != 0 {
		t.Errorf("%+v", rep.Findings)
	}
}
