package htmlx

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// Reference is an element that makes the browser send a Referer header to
// URL: a subresource it loads, or a link or form a visitor follows.
type Reference struct {
	Tag string
	URL *url.URL
	// Policy is the element's own referrer policy (its referrerpolicy
	// attribute, or "no-referrer" for rel=noreferrer), or "".
	Policy string
}

// referenceAttrs maps elements that send a Referer to their URL attribute.
var referenceAttrs = map[string]string{
	"a": "href", "area": "href", "img": "src", "script": "src", "iframe": "src", "frame": "src", "link": "href",
	"form": "action", "audio": "src", "video": "src", "source": "src", "embed": "src",
}

// References returns the document's <meta name="referrer"> policy ("" when
// absent; the last one counts) and its elements that send a Referer,
// resolved against base, keeping only http and https URLs.
func References(base *url.URL, body []byte) (string, []Reference) {
	var meta string
	var out []Reference
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return meta, out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, more := z.TagName()
		tag := string(name)
		attrs := map[string]string{}
		for more {
			var k, v []byte
			k, v, more = z.TagAttr()
			attrs[strings.ToLower(string(k))] = string(v)
		}
		if tag == "meta" {
			if strings.EqualFold(strings.TrimSpace(attrs["name"]), "referrer") {
				meta = strings.ToLower(strings.TrimSpace(attrs["content"]))
			}
			continue
		}
		want, ok := referenceAttrs[tag]
		if !ok {
			continue
		}
		raw, ok := attrs[want]
		if !ok {
			continue
		}
		u := resolve(base, strings.TrimSpace(raw))
		if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		r := Reference{Tag: tag, URL: u, Policy: strings.ToLower(strings.TrimSpace(attrs["referrerpolicy"]))}
		for _, rel := range strings.Fields(strings.ToLower(attrs["rel"])) {
			if rel == "noreferrer" {
				r.Policy = "no-referrer"
			}
		}
		out = append(out, r)
	}
}
