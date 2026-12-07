package inject

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxXMLPoints bounds the points taken from one XML body.
const maxXMLPoints = 50

func (p Point) xmlType() string {
	if p.XMLType != "" {
		return p.XMLType
	}
	return "application/xml"
}

// replaceXML puts val (escaped) in place of the bytes at span.
func replaceXML(doc []byte, span [2]int, val string) ([]byte, error) {
	if span[0] < 0 || span[1] < span[0] || span[1] > len(doc) {
		return nil, errors.New("inject: XML span out of range")
	}
	var esc bytes.Buffer
	if err := xml.EscapeText(&esc, []byte(val)); err != nil {
		return nil, err
	}
	out := append([]byte{}, doc[:span[0]]...)
	out = append(out, esc.Bytes()...)
	return append(out, doc[span[1]:]...), nil
}

// XMLLeaf is an element with no child elements, and where its text is.
type XMLLeaf struct {
	Path  string // element names from the root, such as order/customer/email
	Text  string
	Span  [2]int
	Root  string // the root element's name, with any prefix
	Count int    // the number of leaves before it with the same path
}

// XMLLeaves returns the leaf elements of an XML document, with the byte
// spans of their text (an empty span where an empty element's text would
// be; self-closing elements are left out).
func XMLLeaves(doc []byte) ([]XMLLeaf, error) {
	type frame struct {
		name     string
		hasChild bool
		text     *[2]int
		textVal  string
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = false
	var stack []*frame
	var out []XMLLeaf
	root := ""
	seen := map[string]int{}
	for len(out) < maxXMLPoints {
		before := int(d.InputOffset())
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		after := int(d.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if t.Name.Space != "" {
				name = t.Name.Space + ":" + name
			}
			if root == "" {
				root = name
			}
			if len(stack) > 0 {
				stack[len(stack)-1].hasChild = true
			}
			stack = append(stack, &frame{name: name})
		case xml.CharData:
			if len(stack) > 0 && stack[len(stack)-1].text == nil {
				stack[len(stack)-1].text = &[2]int{before, after}
				stack[len(stack)-1].textVal = string(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("unbalanced XML")
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.hasChild {
				continue
			}
			span := [2]int{before, before}
			if f.text != nil {
				span = *f.text
			}
			if !bytes.HasPrefix(doc[span[1]:], []byte("</")) {
				continue // self-closing: no place for text
			}
			names := make([]string, 0, len(stack)+1)
			for _, s := range stack {
				names = append(names, localName(s.name))
			}
			path := strings.Join(append(names, localName(f.name)), "/")
			out = append(out, XMLLeaf{Path: path, Text: f.textVal, Span: span, Root: root, Count: seen[path]})
			seen[path]++
		}
	}
	return out, nil
}

func localName(n string) string {
	if i := strings.LastIndexByte(n, ':'); i >= 0 {
		return n[i+1:]
	}
	return n
}

// xmlPoints returns a point per leaf element of base.XML.
func xmlPoints(base Point) []Point {
	leaves, err := XMLLeaves(base.XML)
	if err != nil {
		return nil
	}
	var out []Point
	for _, l := range leaves {
		p := base
		p.Location, p.XMLSpan, p.Value = LocXML, l.Span, l.Text
		p.Name = l.Path
		if l.Count > 0 {
			p.Name = fmt.Sprintf("%s[%d]", l.Path, l.Count)
		}
		out = append(out, p)
	}
	return out
}

// RawXML builds a request with markup in place of the point's element text,
// unescaped, for checks that send elements (an XInclude) rather than text.
// Only for LocXML points.
func (p Point) RawXML(ctx context.Context, markup string) (*http.Request, error) {
	if p.Location != LocXML || p.XMLSpan[0] < 0 || p.XMLSpan[1] < p.XMLSpan[0] || p.XMLSpan[1] > len(p.XML) {
		return nil, errors.New("inject: not an XML point")
	}
	body := string(p.XML[:p.XMLSpan[0]]) + markup + string(p.XML[p.XMLSpan[1]:])
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", p.xmlType())
	p.copyHeaders(req)
	return req, nil
}
