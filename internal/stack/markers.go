package stack

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// etagFormats are the ETags servers generate for static files, as test
// /labs/proxy showed them (Apache httpd 2.4, nginx, Tomcat, Express) or as
// documented (Apache httpd 2.2's three parts, IIS). An ETag names the
// server that produced the file, and proxies pass it on unchanged, so it
// often names the origin behind a front end that replaces the Server
// header: firm evidence (it keeps a server in; it excludes nothing).
var etagFormats = []struct {
	name, dim, value string
	re               *regexp.Regexp
	check            func(m []string) bool
}{
	// "size-mtime" with mtime in microseconds (13 hex digits), or
	// "inode-size-mtime" (2.2); mod_deflate adds -gzip or -br.
	{"Apache httpd ETag", Server, "apache", regexp.MustCompile(`^"(?:[0-9a-f]+-)?[0-9a-f]+-[0-9a-f]{13}(?:-gzip|-br)?"$`), nil},
	// "mtime-size" with mtime in seconds (8 hex digits).
	{"nginx ETag", Server, "nginx", regexp.MustCompile(`^"([0-9a-f]{8})-[0-9a-f]+"$`), plausibleSeconds},
	// W/"size-mtime", both decimal, mtime in milliseconds.
	{"Tomcat ETag", Server, "tomcat", regexp.MustCompile(`^W/"\d+-(\d{13})"$`), nil},
	// W/"length-hash": the etag package's (Express), the hash base64.
	{"Express ETag", Language, "node", regexp.MustCompile(`^W/"[0-9a-f]+-[A-Za-z0-9+/]{27}"$`), nil},
	// "hash:change-number".
	{"IIS ETag", Server, "iis", regexp.MustCompile(`^"[0-9a-f]{12,16}:\d+"$`), nil},
}

// plausibleSeconds reports whether m[1] (hex) is a Unix time between 2004
// and a year from now: an nginx ETag's mtime, not any 8 hex digits.
func plausibleSeconds(m []string) bool {
	n, err := strconv.ParseInt(m[1], 16, 64)
	return err == nil && n >= 0x40000000 && n <= time.Now().AddDate(1, 0, 0).Unix()
}

// headerMarkers are applications recognized by headers they add.
var headerMarkers = []struct {
	header, dim, name string
}{
	{"X-Jenkins", Framework, "jenkins"},
	{"X-Hudson", Framework, "jenkins"},
	{"Kbn-Version", Framework, "kibana"},
	{"Kbn-Name", Framework, "kibana"},
	{"X-Magento-Tags", Framework, "magento"},
	{"X-Magento-Cache-Debug", Framework, "magento"},
	{"X-Shopid", Framework, "shopify"},
	{"X-Shopify-Stage", Framework, "shopify"},
}

// pageMarkers are applications recognized by their pages.
var pageMarkers = []struct {
	name, dim, value string
	re               *regexp.Regexp
}{
	{"Jira meta tags", Framework, "jira", regexp.MustCompile(`(?i)<meta[^>]+name=["']application-name["'][^>]+content=["']JIRA["']|<meta[^>]+name=["']ajs-[^"']+["'][^>]+content=["'][^"']*jira`)},
	{"Confluence meta tags", Framework, "confluence", regexp.MustCompile(`(?i)<meta[^>]+name=["']confluence-|ajs-context-path["'][^>]+content=["'][^"']*/wiki|>Confluence<`)},
	{"Nuxt state", Framework, "nuxt", regexp.MustCompile(`window\.__NUXT__|<div id="__nuxt"`)},
	{"Magento scripts", Framework, "magento", regexp.MustCompile(`(?i)/static/(?:version\d+/)?frontend/Magento/|Mage\.Cookies|data-mage-init`)},
}

// fromMarkers adds what ETags, application headers, and page markers show.
func (p *Profile) fromMarkers(ex *httpx.Exchange, ev func(string) Evidence) {
	h := ex.Response.Header
	if st := ex.Response.StatusCode; st < 400 {
		if et := strings.TrimSpace(h.Get("ETag")); et != "" {
			for _, f := range etagFormats {
				m := f.re.FindStringSubmatch(et)
				if m == nil || (f.check != nil && !f.check(m)) {
					continue
				}
				p.Add(f.dim, f.value, Firm, ev("ETag: "+et+" ("+f.name+")"))
				if f.value == "tomcat" {
					p.Add(Language, "java", Firm, ev("ETag: "+et+" ("+f.name+")"))
				}
				break
			}
		}
	}
	for _, m := range headerMarkers {
		if v := h.Get(m.header); v != "" {
			p.Add(m.dim, m.name, Certain, ev(http.CanonicalHeaderKey(m.header)+" header"))
		}
	}
	if !strings.Contains(strings.ToLower(h.Get("Content-Type")), "html") || ex.Response.StatusCode >= 400 {
		return
	}
	for _, m := range pageMarkers {
		if m.re.Match(ex.Body) {
			p.Add(m.dim, m.value, Firm, ev(m.name))
		}
	}
}
