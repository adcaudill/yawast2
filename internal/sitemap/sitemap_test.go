package sitemap

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const urlset = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
  <url><loc>https://example.com/</loc><lastmod>2026-01-01</lastmod></url>
  <url>
    <loc> https://example.com/a?b=1&amp;c=2 </loc>
    <image:image><image:loc>https://cdn.example.com/x.png</image:loc></image:image>
  </url>
  <url><loc>/relative-ignored</loc></url>
  <url><loc>ftp://example.com/ignored</loc></url>
</urlset>`

func TestParseURLSet(t *testing.T) {
	doc, err := Parse([]byte("\xef\xbb\xbf" + urlset))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://example.com/", "https://example.com/a?b=1&c=2"}
	if doc.Kind != URLSet || !reflect.DeepEqual(doc.URLs, want) || doc.Truncated {
		t.Errorf("got %+v", doc)
	}
}

func TestParseIndexAndGzip(t *testing.T) {
	index := `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/s1.xml</loc></sitemap>
  <sitemap><loc>https://example.com/s2.xml.gz</loc></sitemap>
</sitemapindex>`
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(index))
	_ = zw.Close()
	doc, err := Parse(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Kind != Index || len(doc.URLs) != 2 || doc.URLs[1] != "https://example.com/s2.xml.gz" || doc.Truncated {
		t.Errorf("got %+v", doc)
	}
	// A gzip stream cut short still yields what was read, marked truncated.
	cut, err := Parse(buf.Bytes()[:buf.Len()-12])
	if err != nil || !cut.Truncated {
		t.Errorf("cut gzip: %+v, %v", cut, err)
	}
}

func TestParseText(t *testing.T) {
	doc, err := Parse([]byte("https://example.com/a\r\n\nhttp://example.com/b\n"))
	if err != nil || doc.Kind != Text || len(doc.URLs) != 2 {
		t.Errorf("got %+v, %v", doc, err)
	}
}

func TestParseTruncatedXML(t *testing.T) {
	cut, _, _ := strings.Cut(urlset, "<image:image>")
	doc, err := Parse([]byte(cut))
	if err != nil || len(doc.URLs) != 2 || !doc.Truncated {
		t.Errorf("got %+v, %v", doc, err)
	}
}

func TestParseRejectsNonSitemaps(t *testing.T) {
	for name, body := range map[string]string{
		"html":     "<!DOCTYPE html><html><body><a href='https://example.com/'>x</a></body></html>",
		"rss":      `<?xml version="1.0"?><rss><channel><link>https://example.com/</link></channel></rss>`,
		"text":     "Not found\nhttps://example.com/",
		"empty":    "",
		"bad gzip": "\x1f\x8bgarbage",
	} {
		if _, err := Parse([]byte(body)); !errors.Is(err, ErrNotSitemap) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestRobotsSitemaps(t *testing.T) {
	robots := `User-agent: *
Disallow: /admin/ # Sitemap: https://example.com/commented.xml
sitemap: https://example.com/a.xml
SITEMAP:/b.xml
Sitemap: https://example.com/a.xml
Sitemap: https://cdn.example.net/c.xml
Sitemap: javascript:alert(1)
`
	base, _ := url.Parse("https://example.com/robots.txt")
	got := RobotsSitemaps(base, []byte(robots))
	want := []string{"https://example.com/a.xml", "https://example.com/b.xml", "https://cdn.example.net/c.xml"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRobotsPaths(t *testing.T) {
	robots := `User-agent: Googlebot
Disallow: /staging/
User-agent: *
Disallow: /admin/   # back office
Disallow: /admin/
disallow: /backup/*.bak$
Allow: /search?q=
Disallow: /*?sessionid=
Disallow: /
Disallow:
Disallow: //evil.example/x
Disallow: report%20old.html
Sitemap: https://example.com/sitemap.xml
`
	base, _ := url.Parse("https://example.com/robots.txt")
	var got []string
	for _, u := range RobotsPaths(base, []byte(robots)) {
		got = append(got, u.String())
	}
	want := []string{"https://example.com/staging/", "https://example.com/admin/", "https://example.com/backup/",
		"https://example.com/search?q="}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
