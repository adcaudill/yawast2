// Package sitemap parses sitemaps (https://www.sitemaps.org/protocol.html)
// and the directives of robots.txt that point at content: Sitemap, Allow,
// and Disallow.
//
// It accepts XML url sets and sitemap indexes, gzip-compressed or not, and
// plain-text sitemaps (one URL per line). Parsing is tolerant: a document
// cut short by a size limit yields the URLs read before the cut.
package sitemap

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
)

// Kind is the type of a sitemap document.
type Kind string

const (
	URLSet Kind = "urlset"       // lists pages
	Index  Kind = "sitemapindex" // lists other sitemaps
	Text   Kind = "text"         // lists pages, one URL per line
)

// MaxURLs is the protocol's limit on entries per sitemap; parsing stops there.
const MaxURLs = 50000

// maxInflated bounds decompressed gzip sitemaps (the protocol allows 50 MB;
// the scan needs far less), so a compression bomb cannot exhaust memory.
const maxInflated = 16 << 20

// Doc is a parsed sitemap.
type Doc struct {
	Kind Kind
	// URLs are page URLs (URLSet, Text) or sitemap URLs (Index), absolute
	// http(s) URLs only, in document order.
	URLs []string
	// Truncated reports that parsing stopped early: at MaxURLs, at the
	// decompression limit, or at malformed or cut-off content.
	Truncated bool
}

// ErrNotSitemap reports content that is not a sitemap, such as an HTML page
// served for every path.
var ErrNotSitemap = errors.New("not a sitemap")

// Parse parses a sitemap, decompressing gzip content.
func Parse(body []byte) (*Doc, error) {
	gz := false
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, ErrNotSitemap
		}
		inflated, err := io.ReadAll(io.LimitReader(zr, maxInflated+1))
		if len(inflated) == 0 {
			return nil, ErrNotSitemap
		}
		gz = err != nil || len(inflated) > maxInflated // corrupt or cut-off stream
		body = inflated[:min(len(inflated), maxInflated)]
	}
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	var doc *Doc
	var err error
	if bytes.HasPrefix(trimmed, []byte("<")) {
		doc, err = parseXML(trimmed)
	} else {
		doc, err = parseText(trimmed)
	}
	if err != nil {
		return nil, err
	}
	doc.Truncated = doc.Truncated || gz
	return doc, nil
}

func parseXML(body []byte) (*Doc, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	doc := &Doc{}
	var stack []string
	var loc strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if doc.Kind == "" {
				return nil, ErrNotSitemap
			}
			doc.Truncated = doc.Truncated || !errors.Is(err, io.EOF)
			return doc, nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if len(stack) == 0 {
				switch name {
				case "urlset":
					doc.Kind = URLSet
				case "sitemapindex":
					doc.Kind = Index
				default:
					return nil, ErrNotSitemap // HTML, RSS, or other XML
				}
			}
			stack = append(stack, name)
			if name == "loc" {
				loc.Reset()
			}
		case xml.CharData:
			if len(stack) > 0 && stack[len(stack)-1] == "loc" {
				loc.Write(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			// A <loc> counts only directly inside <url> or <sitemap>; image
			// and video extensions nest their own <loc>-like elements.
			if stack[len(stack)-1] == "loc" && len(stack) == 3 {
				parent := stack[1]
				if (doc.Kind == URLSet && parent == "url") || (doc.Kind == Index && parent == "sitemap") {
					if u, ok := absURL(loc.String()); ok {
						doc.URLs = append(doc.URLs, u)
						if len(doc.URLs) >= MaxURLs {
							doc.Truncated = true
							return doc, nil
						}
					}
				}
			}
			stack = stack[:len(stack)-1]
		}
	}
}

// parseText accepts a text sitemap only if every non-blank line is an
// absolute http(s) URL, so that ordinary text and error pages are rejected.
func parseText(body []byte) (*Doc, error) {
	doc := &Doc{Kind: Text}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		u, ok := absURL(line)
		if !ok {
			return nil, ErrNotSitemap
		}
		doc.URLs = append(doc.URLs, u)
		if len(doc.URLs) >= MaxURLs {
			doc.Truncated = true
			break
		}
	}
	if sc.Err() != nil {
		doc.Truncated = true
	}
	if len(doc.URLs) == 0 {
		return nil, ErrNotSitemap
	}
	return doc, nil
}

func absURL(s string) (string, bool) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return u.String(), true
}

// RobotsSitemaps returns the URLs of Sitemap directives in a robots.txt,
// resolved against the robots.txt URL. The directive is independent of
// user-agent groups and its name is case-insensitive.
func RobotsSitemaps(robotsURL *url.URL, body []byte) []string {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "sitemap") {
			continue
		}
		u, err := robotsURL.Parse(strings.TrimSpace(value))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if s := u.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// RobotsPaths returns the paths of Allow and Disallow rules in a robots.txt,
// from every user-agent group, resolved against the robots.txt URL. Rules
// often name content that is not linked (admin, staging, backup areas).
//
// Wildcard rules are cut at the first "*" or "$" ("/admin/*.php" becomes
// "/admin/"); rules that reduce to "/" or nothing, and rules for other hosts,
// are dropped.
func RobotsPaths(robotsURL *url.URL, body []byte) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if name = strings.TrimSpace(name); !strings.EqualFold(name, "disallow") && !strings.EqualFold(name, "allow") {
			continue
		}
		value = strings.TrimSpace(value)
		if i := strings.IndexAny(value, "*$"); i >= 0 {
			value = value[:i]
		}
		if value == "" || value == "/" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
			continue
		}
		u, err := robotsURL.Parse(value)
		if err != nil || u.Host != robotsURL.Host || u.Path == "/" && u.RawQuery == "" {
			continue
		}
		if k := u.String(); !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return out
}
