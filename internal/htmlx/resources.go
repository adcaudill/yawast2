package htmlx

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// Resource is a URL an HTML page loads or submits to.
type Resource struct {
	Tag       string // script, link, img, iframe, form, ...
	Attr      string // src, href, action, ...
	Rel       string // for <link>, the rel attribute (lower case)
	URL       *url.URL
	Integrity string // Subresource Integrity hash, if any
}

// Active reports whether the resource can run code or restyle the page
// (scripts, stylesheets, frames, plugins), as opposed to passive content.
func (r Resource) Active() bool {
	switch r.Tag {
	case "script", "iframe", "frame", "object", "embed":
		return true
	case "link":
		return strings.Contains(r.Rel, "stylesheet")
	}
	return false
}

var resourceAttrs = map[string]string{
	"script": "src", "img": "src", "iframe": "src", "frame": "src", "audio": "src", "video": "src",
	"source": "src", "embed": "src", "object": "data", "link": "href", "form": "action",
}

// Resources returns the subresources and form targets of an HTML document,
// resolved against base.
func Resources(base *url.URL, body []byte) []Resource {
	var out []Resource
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, more := z.TagName()
		tag := string(name)
		want, ok := resourceAttrs[tag]
		if !ok {
			continue
		}
		r := Resource{Tag: tag, Attr: want}
		var raw string
		for more {
			var k, v []byte
			k, v, more = z.TagAttr()
			switch strings.ToLower(string(k)) {
			case want:
				raw = strings.TrimSpace(string(v))
			case "integrity":
				r.Integrity = strings.TrimSpace(string(v))
			case "rel":
				r.Rel = strings.ToLower(string(v))
			}
		}
		if raw == "" {
			continue
		}
		if tag == "link" && !strings.Contains(r.Rel, "stylesheet") && !strings.Contains(r.Rel, "preload") &&
			!strings.Contains(r.Rel, "modulepreload") && !strings.Contains(r.Rel, "icon") {
			continue // navigation links (canonical, alternate, ...) are not loaded
		}
		if r.URL = resolve(base, raw); r.URL != nil {
			out = append(out, r)
		}
	}
}
