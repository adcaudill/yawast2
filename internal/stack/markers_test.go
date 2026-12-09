package stack

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/software"
)

// TestETags reads ETags captured from the servers in test/labs/proxy, and
// documented ones (Apache 2.2, IIS), and look-alikes that aren't.
func TestETags(t *testing.T) {
	for _, tt := range []struct{ etag, dim, value string }{
		{`"bf-65fcf41ad2840"`, Server, "apache"},
		{`"bf-65fcf41ad2840-gzip"`, Server, "apache"},
		{`"1c3e9a-bf-65fcf41ad2840"`, Server, "apache"},
		{`"67ffa8c6-267"`, Server, "nginx"},
		{`W/"3-1796773524650"`, Server, "tomcat"},
		{`W/"2f-cG6TvLB+UvnBUL8XYd+iSwLHR1Y"`, Language, "node"},
		{`"8b3cd4d8a8e5d81:0"`, Server, "iis"},
		{`"d41d8cd98f00b204e9800998ecf8427e"`, "", ""},   // S3: an MD5
		{`"d41d8cd98f00b204e9800998ecf8427e-3"`, "", ""}, // S3 multipart
		{`"00000001-267"`, "", ""},                       // not a plausible time
		{`W/"123"`, "", ""},
	} {
		ex := exchange(t, "https://example.com/app.css", 200, http.Header{"ETag": {tt.etag}, "Content-Type": {"text/css"}}, "")
		p := fromExchanges(engine.Settings{}, "example.com", ex)
		if tt.dim == "" {
			if len(p.Values(Server))+len(p.Values(Language)) > 0 {
				t.Errorf("%s: %v %v, want nothing", tt.etag, p.Values(Server), p.Values(Language))
			}
			continue
		}
		if v, ok := p.Get(tt.dim, tt.value); !ok || v.Confidence != Firm {
			t.Errorf("%s: %s %s missing or not firm (%v)", tt.etag, tt.dim, tt.value, v)
		}
	}
}

func TestMarkers(t *testing.T) {
	html := http.Header{"Content-Type": {"text/html"}}
	for _, tt := range []struct {
		h          http.Header
		body, want string
	}{
		{http.Header{"X-Jenkins": {"2.462.3"}}, "", "jenkins"},
		{http.Header{"Kbn-Version": {"8.15.0"}}, "", "kibana"},
		{http.Header{"X-Magento-Tags": {"store"}}, "", "magento"},
		{http.Header{"X-Shopid": {"12345"}}, "", "shopify"},
		{html, `<meta name="application-name" content="JIRA" data-name="jira"><meta name="ajs-version-number" content="9.12.2">`, "jira"},
		{html, `<meta name="confluence-request-time" content="1"><meta name="ajs-version-number" content="8.5.4">`, "confluence"},
		{html, `<div id="__nuxt"></div><script>window.__NUXT__={}</script>`, "nuxt"},
	} {
		ex := exchange(t, "https://example.com/", 200, tt.h, tt.body)
		p := fromExchanges(engine.Settings{}, "example.com", ex)
		if _, ok := p.Get(Framework, tt.want); !ok {
			t.Errorf("%v %q: no %s", tt.h, tt.body, tt.want)
		}
	}
	// Their versions, for checks' Affects.
	for _, tt := range []struct {
		h       http.Header
		body    string
		product string
		version string
	}{
		{http.Header{"X-Jenkins": {"2.462.3"}}, "", "jenkins", "2.462.3"},
		{http.Header{"Kbn-Version": {"8.15.0"}}, "", "kibana", "8.15.0"},
		{html, `<meta name="application-name" content="JIRA"><meta name="ajs-version-number" content="9.12.2">`, "jira", "9.12.2"},
		{html, `<meta name="confluence-request-time" content="1"><meta name="ajs-version-number" content="8.5.4">`, "confluence", "8.5.4"},
	} {
		ex := exchange(t, "https://example.com/", 200, tt.h, tt.body)
		ds := software.Identify(ex)
		if len(ds) != 1 || ds[0].Product != tt.product || ds[0].Version != tt.version {
			t.Errorf("%s: %+v", tt.product, ds)
		}
	}
}

// TestLinks: a link or form action's extension shows its language, firmly,
// and never rules another out.
func TestLinks(t *testing.T) {
	ex := exchange(t, "https://example.com/", 200, http.Header{"Content-Type": {"text/html"}, "X-Powered-By": {"ASP.NET"}}, "<html></html>")
	p := fromExchanges(engine.Settings{}, "example.com", ex)
	target, _ := url.Parse("https://example.com/")
	p.fromLinks(target, []string{"/about", "/legacy/login.php", "/x/run.cgi"})
	if v, ok := p.Get(Language, "php"); !ok || v.Confidence != Firm || v.Evidence[0].Signal != "link to /legacy/login.php" {
		t.Errorf("php: %v %v", v, ok)
	}
	if v, _ := p.Get(Language, "perl"); v.Confidence != Tentative {
		t.Errorf(".cgi: %v, want tentative", v)
	}
	if !p.Shows(Language, "php") {
		t.Error("a .php link doesn't show PHP")
	}
	if ex, r := p.ExcludesReq(engine.Requirement{Dimension: Language, Names: []string{"php"}}); ex {
		t.Errorf("PHP excluded despite the link: %s", r)
	}
}
