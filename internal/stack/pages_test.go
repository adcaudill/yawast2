package stack

import (
	"net/http"
	"os"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
)

// TestErrorPages reads default error pages captured from the servers in
// test/labs/proxy.
func TestErrorPages(t *testing.T) {
	for file, want := range map[string][2]string{
		"nginx-404.html":   {Server, "nginx"},
		"apache-404.html":  {Server, "apache"},
		"tomcat-404.html":  {Server, "tomcat"},
		"express-404.html": {Language, "node"},
		"haproxy-400.html": {Edge, "haproxy"},
		"squid-400.html":   {Edge, "squid"},
		"varnish-503.html": {Edge, "varnish"},
	} {
		body, err := os.ReadFile("testdata/errorpages/" + file) //nolint:gosec // the test's own fixtures
		if err != nil {
			t.Fatal(err)
		}
		if name, dim, value := ErrorPageComponent(body); dim != want[0] || value != want[1] {
			t.Errorf("%s: %s %s %s, want %v", file, name, dim, value, want)
		}
	}
	if name, _, _ := ErrorPageComponent([]byte("<html><body>Not here</body></html>")); name != "" {
		t.Errorf("a custom page: %s", name)
	}
}

func TestProxyHeaders(t *testing.T) {
	for _, tt := range []struct {
		h    http.Header
		want string
	}{
		{http.Header{"Server": {"envoy"}}, "envoy"},
		{http.Header{"X-Envoy-Upstream-Service-Time": {"3"}}, "envoy"},
		{http.Header{"Server": {"awselb/2.0"}}, "aws-alb"},
		{http.Header{"Via": {"1.1 abc123 (squid/6.6)"}}, "squid"},
		{http.Header{"Via": {"http/1.1 ats (ApacheTrafficServer/9.2.3)"}}, "traffic-server"},
		{http.Header{"Via": {"1.1 google"}}, "google-cloud-load-balancer"},
		{http.Header{"Via": {"1.1 proxy.example"}}, "proxy"},
		{http.Header{"Server": {"nginx"}}, ""},
	} {
		dim, value, _ := ServerComponent(tt.h, true)
		if tt.want == "" && dim == Edge || tt.want != "" && value != tt.want {
			t.Errorf("%v: %s %s, want %s", tt.h, dim, value, tt.want)
		}
	}
}

// TestTiers: behind a proxy, a server rules others out only when both
// tiers are identified, and a server's version counts only for a tier.
func TestTiers(t *testing.T) {
	traversal := []engine.Affected{{Product: "apache_httpd", Versions: []string{"2.4.49 - 2.4.50"}}}
	nginx := exchange(t, "https://example.com/", 200, http.Header{"Server": {"nginx/1.27.5"}}, "")
	apacheHdr := exchange(t, "https://example.com/", 200, http.Header{"Server": {"Apache/2.4.71 (Unix)"}}, "")

	// One server, no proxy seen: nginx rules Apache out.
	p := fromExchanges(engine.Settings{}, "example.com", nginx)
	if ex, _ := p.Excludes(Server, "apache"); !ex {
		t.Error("nginx alone: apache not excluded")
	}
	// A proxy seen (TRACE), the origin unknown: nothing ruled out.
	p = fromExchanges(engine.Settings{}, "example.com", nginx)
	p.SetTiers(true, Server, "nginx", "", "")
	if ex, why := p.Excludes(Server, "apache"); ex {
		t.Errorf("nginx in front of an unknown origin: apache excluded (%s)", why)
	}
	// Both tiers: nginx in front of apache; iis is ruled out, apache isn't.
	p.SetTiers(true, Server, "nginx", Server, "apache")
	if ex, _ := p.Excludes(Server, "apache"); ex {
		t.Error("nginx in front of apache: apache excluded")
	}
	if ex, _ := p.Excludes(Server, "iis"); !ex {
		t.Error("nginx in front of apache: iis not excluded")
	}
	// A server's version behind a proxy: only with both tiers known, for one
	// of them.
	p = fromExchanges(engine.Settings{}, "example.com", apacheHdr)
	p.SetTiers(true, Edge, "varnish", "", "")
	if ex, _ := p.ExcludesAffected(traversal); ex {
		t.Error("an Apache version behind an unknown origin excluded")
	}
	p.SetTiers(true, Edge, "varnish", Server, "apache")
	if ex, why := p.ExcludesAffected(traversal); !ex {
		t.Errorf("varnish in front of apache 2.4.71: not excluded (%s)", why)
	}
	// A CDN's headers alone mark a proxy: Server headers then rule nothing out.
	cdn := exchange(t, "https://example.com/", 200, http.Header{"Server": {"Apache/2.4.71 (Ubuntu)"}, "Via": {"1.1 proxy.example"}}, "")
	p = fromExchanges(engine.Settings{}, "example.com", cdn)
	if ex, why := p.Excludes(OS, "windows"); ex {
		t.Errorf("behind a proxy, the Server header's OS excluded windows (%s)", why)
	}
}
