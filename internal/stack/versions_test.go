package stack

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/versions"
)

func TestInRange(t *testing.T) {
	for _, tt := range []struct {
		v, r string
		in   bool
	}{
		{"2.4.49", "2.4.49 - 2.4.50", true},
		{"2.4.50", "2.4.49 - 2.4.50", true},
		{"2.4.51", "2.4.49 - 2.4.50", false},
		{"2.4.48", "2.4.49 - 2.4.50", false},
		{"2.4", "2.4.49 - 2.4.50", true}, // ServerTokens Minor: any 2.4.x
		{"2.2", "2.4.49 - 2.4.50", false},
		{"2", "2.4.49 - 2.4.50", true},
		{"2.4.48", "<=2.4.48", true},
		{"2.4.49", "<=2.4.48", false},
		{"2.2.34", "<=2.4.48", true},
		{"7.1.32", "<7.1.33", true},
		{"7.1.33", "<7.1.33", false},
		{"7.1", "<7.1.33", true},
		{"7.2", "<7.1.33", false},
		{"7.4.33", "<7.1.33", false},
		{"10.0.27", "10.0 - 10.1.34", true}, // a whole line as the low bound
		{"10.1.34", "10.0 - 10.1.34", true},
		{"10.1.35", "10.0 - 10.1.34", false},
		{"9.0.0", "9.0.0.M1 - 9.0.98", true}, // milestones count as the release
		{"8.0.53", "8.0 - 8.0", true},
		{"8.5.5", "8.5.6 - 9.0.108", false},
		{"8.5.100", "8.5.6 - 9.0.108", true},
		{"6.9.4", "6.9 - 6.9.4", true},
		{"6.9.5", "6.9 - 6.9.4", false},
		{"1.2.3", "nonsense - range", true}, // unreadable: rules nothing out
	} {
		v, _ := versions.ParseVersion(tt.v)
		if got := inRange(v, tt.r); got != tt.in {
			t.Errorf("%s in %q: %v, want %v", tt.v, tt.r, got, tt.in)
		}
	}
}

func exchange(t *testing.T, rawURL string, status int, header http.Header, body string) *httpx.Exchange {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	for k, vs := range header {
		for _, v := range vs {
			rec.Header().Add(k, v) // canonical, as a real response's are
		}
	}
	rec.WriteHeader(status)
	_, _ = rec.WriteString(body)
	return &httpx.Exchange{Request: &http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}, Response: rec.Result(), Body: []byte(body)}
}

func TestExcludesAffected(t *testing.T) {
	traversal := []engine.Affected{{Product: "apache_httpd", Versions: []string{"2.4.49 - 2.4.50"}}}
	apache := func(v string) *httpx.Exchange {
		return exchange(t, "https://example.com/", 200, http.Header{"Server": {"Apache/" + v + " (Ubuntu)"}}, "<html></html>")
	}
	tests := []struct {
		name string
		exs  []*httpx.Exchange
		want bool
	}{
		{"a newer release", []*httpx.Exchange{apache("2.4.58")}, true},
		{"an affected release", []*httpx.Exchange{apache("2.4.49")}, false},
		{"the line only", []*httpx.Exchange{apache("2.4")}, false},
		{"two releases (load balanced)", []*httpx.Exchange{apache("2.4.58"), apache("2.4.49")}, false},
		{"the line, then a release", []*httpx.Exchange{apache("2.4"), apache("2.4.58")}, true},
		{"no version", []*httpx.Exchange{exchange(t, "https://example.com/", 200, http.Header{"Server": {"Apache"}}, "")}, false},
		{"another host's version", []*httpx.Exchange{exchange(t, "https://cdn.example.net/", 200, http.Header{"Server": {"Apache/2.4.58"}}, "")}, false},
	}
	for _, tt := range tests {
		p := fromExchanges(engine.Settings{}, "example.com", tt.exs...)
		ex, why := p.ExcludesAffected(traversal)
		if ex != tt.want {
			t.Errorf("%s: %v (%s)", tt.name, ex, why)
		}
		if ex && (!strings.Contains(why, "Apache HTTP Server 2.4.49 - 2.4.50") || !strings.Contains(why, "Server: Apache/2.4.58")) {
			t.Errorf("%s: reason %q", tt.name, why)
		}
	}
	// --stack off rules nothing out.
	p := fromExchanges(engine.Settings{Stack: "off"}, "example.com", apache("2.4.58"))
	if ex, _ := p.ExcludesAffected(traversal); ex {
		t.Error("--stack off excluded")
	}
	// Every product must be ruled out; an unknown one keeps the check in.
	both := []engine.Affected{traversal[0], {Product: "varnish", Versions: []string{"<7.0.2"}}}
	if ex, _ := fromExchanges(engine.Settings{}, "example.com", apache("2.4.58")).ExcludesAffected(both); ex {
		t.Error("an unknown product's version excluded")
	}
	// Tomcat's version from its error page.
	tomcat := exchange(t, "https://example.com/x.jsp", 404, http.Header{"Content-Type": {"text/html"}},
		"<html><body><h3>Apache Tomcat/9.0.99</h3></body></html>")
	ex, why := fromExchanges(engine.Settings{}, "example.com", tomcat).ExcludesAffected(
		[]engine.Affected{{Product: "apache_tomcat", Versions: []string{"<=9.0.98", "10.0 - 10.1.34", "11.0.0 - 11.0.2"}}})
	if !ex || !strings.Contains(why, "9.0.99 (Apache Tomcat/9.0.99 (error page))") {
		t.Errorf("tomcat: %v %q", ex, why)
	}
}

func TestWordPressInstalls(t *testing.T) {
	wp2shell := []engine.Affected{{Product: "wordpress", Versions: []string{"6.9 - 6.9.4", "7.0 - 7.0.1"}}}
	html := http.Header{"Content-Type": {"text/html"}}
	blog := exchange(t, "https://example.com/blog/", 200, html,
		`<meta name="generator" content="WordPress 4.9.8"><link rel="stylesheet" href="/blog/wp-content/themes/x/style.css">`)
	press := exchange(t, "https://example.com/press/", 200, html,
		`<link rel="stylesheet" href="https://example.com/press/wp-content/themes/y/style.css">`) // version hidden
	cdn := exchange(t, "https://example.com/about", 200, html, `<img src="https://cdn.example.net/assets/wp-content/x.png">`)
	if ex, why := fromExchanges(engine.Settings{}, "example.com", blog, cdn).ExcludesAffected(wp2shell); !ex {
		t.Errorf("one install (another host's assets aside): not excluded (%s)", why)
	}
	if ex, why := fromExchanges(engine.Settings{}, "example.com", blog, press).ExcludesAffected(wp2shell); ex {
		t.Errorf("two installs, one hidden: excluded (%s)", why)
	}
	p := fromExchanges(engine.Settings{}, "example.com", blog, press)
	if vs := p.Versions(); len(vs) != 1 || !strings.Contains(vs[0], "one of 2 installs") {
		t.Errorf("versions %v", vs)
	}
}
