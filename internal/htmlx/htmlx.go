// Package htmlx extracts links and forms from HTML documents.
package htmlx

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// Field is a single form control.
type Field struct {
	Name  string
	Type  string // input type, or "textarea"/"select"
	Value string
}

// Form is an HTML form resolved against the page URL.
type Form struct {
	Action  *url.URL
	Method  string // upper-case; defaults to GET
	Enctype string
	Fields  []Field
}

// Parse returns the absolute links and forms found in body. Only http(s)
// links are returned; fragments are stripped.
func Parse(base *url.URL, body []byte) (links []*url.URL, forms []Form) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, nil
	}
	seen := map[string]bool{}
	addLink := func(ref string) {
		u := resolve(base, ref)
		if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.Fragment, u.RawFragment = "", ""
		if k := u.String(); !seen[k] {
			seen[k] = true
			links = append(links, u)
		}
	}

	var cur *Form
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "a", "link", "area":
				if v, ok := attr(n, "href"); ok {
					addLink(v)
				}
			case "script", "iframe", "frame", "img":
				if v, ok := attr(n, "src"); ok {
					addLink(v)
				}
			case "form":
				f := Form{Method: "GET", Action: base}
				if v, ok := attr(n, "method"); ok && v != "" {
					f.Method = strings.ToUpper(v)
				}
				if v, ok := attr(n, "action"); ok && v != "" {
					if u := resolve(base, v); u != nil {
						f.Action = u
					}
				}
				f.Enctype, _ = attr(n, "enctype")
				prev := cur
				cur = &f
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
				forms = append(forms, f)
				cur = prev
				return
			case "input", "textarea", "select", "button":
				if cur != nil {
					if name, ok := attr(n, "name"); ok && name != "" {
						typ := n.Data
						if n.Data == "input" || n.Data == "button" {
							typ, _ = attr(n, "type")
							if typ == "" {
								typ = map[string]string{"input": "text", "button": "submit"}[n.Data]
							}
						}
						val, _ := attr(n, "value")
						cur.Fields = append(cur.Fields, Field{Name: name, Type: strings.ToLower(typ), Value: val})
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return links, forms
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val), true
		}
	}
	return "", false
}

func resolve(base *url.URL, ref string) *url.URL {
	r, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	return base.ResolveReference(r)
}

// Title returns the text of the document's first <title> element, with
// whitespace collapsed, or "" if there is none. Long titles are cut at 200
// characters.
func Title(body []byte) string {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken:
			if name, _ := z.TagName(); string(name) != "title" {
				continue
			}
			if z.Next() != html.TextToken {
				return ""
			}
			t := strings.Join(strings.Fields(string(z.Text())), " ")
			if r := []rune(t); len(r) > 200 {
				t = string(r[:200])
			}
			return t
		}
	}
}
