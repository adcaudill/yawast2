package apidesc

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/inject"
)

// Namespaces of WSDL 1.1, its SOAP bindings, XML Schema, and SOAP envelopes.
const (
	nsWSDL     = "http://schemas.xmlsoap.org/wsdl/"
	nsSOAP11   = "http://schemas.xmlsoap.org/wsdl/soap/"
	nsSOAP12   = "http://schemas.xmlsoap.org/wsdl/soap12/"
	nsXSD      = "http://www.w3.org/2001/XMLSchema"
	envSOAP11  = "http://schemas.xmlsoap.org/soap/envelope/"
	envSOAP12  = "http://www.w3.org/2003/05/soap-envelope"
	maxImports = 10
	maxDepth   = 6
)

// WSDL is a parsed WSDL 1.1 document: its SOAP operations, as injection
// points.
type WSDL struct {
	Name       string // the service's name
	Namespace  string // targetNamespace
	Endpoints  []string
	Operations int
	Points     []inject.Point
	// Skipped counts operations not turned into points, by reason.
	Skipped map[string]int
	// Moved lists the endpoint origins moved to the document's host.
	Moved []string
}

// Fetch reads an imported document (a WSDL or XML Schema) by URL.
type Fetch func(u *url.URL) ([]byte, error)

// IsWSDL reports whether body looks like a WSDL 1.1 document.
func IsWSDL(body []byte) bool {
	return wsdlMarker.Match(body) && bytes.Contains(body, []byte(nsWSDL))
}

var wsdlMarker = regexp.MustCompile(`<(?:[\w.-]+:)?definitions[\s>]`)

// ParseWSDL reads a WSDL document fetched from docURL; imports on the same
// host are read with fetch (nil: none). Endpoints keep the addresses the
// document names.
func ParseWSDL(docURL *url.URL, body []byte, fetch Fetch) (*WSDL, error) {
	return parseWSDL(docURL, nil, body, fetch)
}

// ParseWSDLAt reads a WSDL document given for target (a file, or a URL):
// endpoints move to target's host and scheme, keeping their paths.
func ParseWSDLAt(target *url.URL, body []byte, fetch Fetch) (*WSDL, error) {
	return parseWSDL(target, target, body, fetch)
}

// node is an XML element.
type node struct {
	name     xml.Name
	attrs    []xml.Attr
	children []*node
	text     string
	// ns maps the prefixes in scope to namespaces.
	ns map[string]string
}

func (n *node) attr(name string) string {
	for _, a := range n.attrs {
		if a.Name.Local == name && (a.Name.Space == "" || a.Name.Space == n.name.Space) {
			return a.Value
		}
	}
	return ""
}

func (n *node) kids(space, local string) []*node {
	var out []*node
	for _, c := range n.children {
		if c.name.Space == space && (local == "" || c.name.Local == local) {
			out = append(out, c)
		}
	}
	return out
}

// qname resolves a prefixed name ("tns:Order") in n's scope.
func (n *node) qname(v string) xml.Name {
	prefix, local, ok := strings.Cut(v, ":")
	if !ok {
		return xml.Name{Space: n.ns[""], Local: v}
	}
	return xml.Name{Space: n.ns[prefix], Local: local}
}

// parseXML reads a document into nodes, tracking namespace prefixes.
func parseXML(body []byte) (*node, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	var stack []*node
	var root *node
	for {
		tok, err := d.RawToken()
		if err != nil {
			if root == nil {
				return nil, errors.New("not an XML document")
			}
			return root, nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &node{ns: map[string]string{}}
			if len(stack) > 0 {
				for k, v := range stack[len(stack)-1].ns {
					n.ns[k] = v
				}
			}
			for _, a := range t.Attr {
				switch {
				case a.Name.Space == "xmlns":
					n.ns[a.Name.Local] = a.Value
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					n.ns[""] = a.Value
				default:
					n.attrs = append(n.attrs, xml.Attr{Name: xml.Name{Space: n.ns[a.Name.Space], Local: a.Name.Local}, Value: a.Value})
				}
			}
			n.name = xml.Name{Space: n.ns[t.Name.Space], Local: t.Name.Local}
			for i, a := range n.attrs { // attributes without a prefix have no namespace
				if a.Name.Space == n.ns[""] {
					n.attrs[i].Name.Space = ""
				}
			}
			if len(stack) == 0 {
				root = n
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			}
		}
	}
}

// schemaSet holds the XML Schema declarations a WSDL's messages use.
type schemaSet struct {
	elements map[xml.Name]*schemaDecl
	types    map[xml.Name]*schemaDecl
}

type schemaDecl struct {
	n         *node
	namespace string
	qualified bool // elementFormDefault="qualified"
}

// loader reads a WSDL and its imports.
type loader struct {
	fetch   Fetch
	host    string
	fetched map[string]bool
	defs    []*node
	schemas schemaSet
}

func (l *loader) load(u *url.URL, body []byte) error {
	root, err := parseXML(body)
	if err != nil {
		return err
	}
	switch {
	case root.name.Space == nsWSDL && root.name.Local == "definitions":
		l.defs = append(l.defs, root)
		for _, imp := range root.kids(nsWSDL, "import") {
			l.importDoc(u, imp.attr("location"))
		}
		for _, types := range root.kids(nsWSDL, "types") {
			for _, s := range types.kids(nsXSD, "schema") {
				l.addSchema(u, s)
			}
		}
	case root.name.Space == nsXSD && root.name.Local == "schema":
		l.addSchema(u, root)
	default:
		return errors.New("not a WSDL 1.1 document")
	}
	return nil
}

func (l *loader) importDoc(base *url.URL, ref string) {
	if ref == "" || l.fetch == nil || len(l.fetched) >= maxImports {
		return
	}
	u, err := base.Parse(ref)
	if err != nil || !strings.EqualFold(u.Host, l.host) || l.fetched[u.String()] {
		return
	}
	l.fetched[u.String()] = true
	if body, err := l.fetch(u); err == nil {
		_ = l.load(u, body)
	}
}

func (l *loader) addSchema(u *url.URL, s *node) {
	ns := s.attr("targetNamespace")
	qualified := s.attr("elementFormDefault") == "qualified"
	for _, c := range s.children {
		if c.name.Space != nsXSD {
			continue
		}
		switch c.name.Local {
		case "element":
			l.schemas.elements[xml.Name{Space: ns, Local: c.attr("name")}] = &schemaDecl{n: c, namespace: ns, qualified: qualified}
		case "complexType", "simpleType":
			l.schemas.types[xml.Name{Space: ns, Local: c.attr("name")}] = &schemaDecl{n: c, namespace: ns, qualified: qualified}
		case "import", "include":
			l.importDoc(u, c.attr("schemaLocation"))
		}
	}
}

// readOnlyOp recognizes operation names that only read.
var readOnlyOp = regexp.MustCompile(`^(?i:get|find|search|list|lookup|query|read|fetch|check|validate|is|has)`)

func parseWSDL(docURL, rebase *url.URL, body []byte, fetch Fetch) (*WSDL, error) {
	l := &loader{fetch: fetch, host: docURL.Host, fetched: map[string]bool{docURL.String(): true},
		schemas: schemaSet{elements: map[xml.Name]*schemaDecl{}, types: map[xml.Name]*schemaDecl{}}}
	if err := l.load(docURL, body); err != nil {
		return nil, err
	}
	if len(l.defs) == 0 {
		return nil, errors.New("not a WSDL 1.1 document")
	}
	w := &WSDL{Namespace: l.defs[0].attr("targetNamespace"), Skipped: map[string]int{}}

	// Messages, port types, and bindings, across the document and its
	// imports.
	messages := map[xml.Name][]*node{}
	portTypes := map[xml.Name]*node{}
	bindings := map[xml.Name]*node{}
	var services []*node
	for _, d := range l.defs {
		tns := d.attr("targetNamespace")
		for _, m := range d.kids(nsWSDL, "message") {
			messages[xml.Name{Space: tns, Local: m.attr("name")}] = m.kids(nsWSDL, "part")
		}
		for _, pt := range d.kids(nsWSDL, "portType") {
			portTypes[xml.Name{Space: tns, Local: pt.attr("name")}] = pt
		}
		for _, b := range d.kids(nsWSDL, "binding") {
			bindings[xml.Name{Space: tns, Local: b.attr("name")}] = b
		}
		services = append(services, d.kids(nsWSDL, "service")...)
	}

	seen := map[string]bool{}
	for _, svc := range services {
		if w.Name == "" {
			w.Name = svc.attr("name")
		}
		// SOAP 1.1 ports first: a service offering both is tested once.
		ports := svc.kids(nsWSDL, "port")
		sort.SliceStable(ports, func(i, j int) bool { return soapVersion(ports[i]) < soapVersion(ports[j]) })
		for _, port := range ports {
			version := soapVersion(port)
			if version == 0 {
				w.Skipped["not a SOAP port (HTTP binding)"]++
				continue
			}
			addr := soapAddress(port)
			endpoint, err := docURL.Parse(addr)
			if err != nil || addr == "" {
				w.Skipped["no endpoint address"]++
				continue
			}
			// A document given for the target moves every endpoint there. One
			// found on a site whose endpoints name another host (an internal
			// name, or localhost, behind a proxy) moves them to the document's
			// host, which is the one the scan tests.
			on := rebase
			if on == nil && !strings.EqualFold(endpoint.Host, docURL.Host) {
				on = docURL
				w.Moved = append(w.Moved, endpoint.Scheme+"://"+endpoint.Host)
			}
			if on != nil {
				e := url.URL{Scheme: on.Scheme, Host: on.Host, Path: endpoint.Path, RawPath: endpoint.RawPath, RawQuery: endpoint.RawQuery}
				endpoint = &e
			}
			b := bindings[port.qname(port.attr("binding"))]
			if b == nil {
				w.Skipped["binding not found"]++
				continue
			}
			w.Endpoints = append(w.Endpoints, endpoint.String())
			pt := portTypes[b.qname(b.attr("type"))]
			style := "document"
			for _, sb := range append(b.kids(nsSOAP11, "binding"), b.kids(nsSOAP12, "binding")...) {
				if s := sb.attr("style"); s != "" {
					style = s
				}
			}
			for _, op := range b.kids(nsWSDL, "operation") {
				name := op.attr("name")
				if seen[endpoint.Path+"|"+name] {
					continue
				}
				seen[endpoint.Path+"|"+name] = true
				w.Operations++
				p, reason := l.operationPoint(w, endpoint, version, style, op, pt, messages)
				if reason != "" {
					w.Skipped[reason]++
					continue
				}
				w.Points = append(w.Points, p...)
			}
		}
	}
	return w, nil
}

// soapVersion returns 11 or 12 for a SOAP port, or 0.
func soapVersion(port *node) int {
	switch {
	case len(port.kids(nsSOAP11, "address")) > 0:
		return 11
	case len(port.kids(nsSOAP12, "address")) > 0:
		return 12
	}
	return 0
}

func soapAddress(port *node) string {
	for _, a := range append(port.kids(nsSOAP11, "address"), port.kids(nsSOAP12, "address")...) {
		return a.attr("location")
	}
	return ""
}

// operationPoint builds an operation's sample request and turns it into
// injection points.
func (l *loader) operationPoint(w *WSDL, endpoint *url.URL, version int, style string, op, pt *node,
	messages map[xml.Name][]*node) ([]inject.Point, string) {
	name := op.attr("name")
	action, bodyNS := "", w.Namespace
	for _, so := range append(op.kids(nsSOAP11, "operation"), op.kids(nsSOAP12, "operation")...) {
		action = so.attr("soapAction")
		if s := so.attr("style"); s != "" {
			style = s
		}
	}
	for _, in := range op.kids(nsWSDL, "input") {
		for _, sb := range append(in.kids(nsSOAP11, "body"), in.kids(nsSOAP12, "body")...) {
			if ns := sb.attr("namespace"); ns != "" {
				bodyNS = ns
			}
		}
	}
	if pt == nil {
		return nil, "port type not found"
	}
	var input *node
	for _, o := range pt.kids(nsWSDL, "operation") {
		if o.attr("name") == name {
			for _, in := range o.kids(nsWSDL, "input") {
				input = in
			}
		}
	}
	if input == nil {
		return nil, "no input message"
	}
	parts := messages[input.qname(input.attr("message"))]

	var payload strings.Builder
	if style == "rpc" {
		payload.WriteString(`<op:` + name + ` xmlns:op="` + xmlEscape(bodyNS) + `">`)
		for _, part := range parts {
			payload.WriteString(l.sampleNamed(part.attr("name"), "", part.qname(part.attr("type")), 0))
		}
		payload.WriteString(`</op:` + name + `>`)
	} else {
		for _, part := range parts {
			if el := part.attr("element"); el != "" {
				payload.WriteString(l.sampleElement(part.qname(el), 0))
			} else if t := part.attr("type"); t != "" {
				payload.WriteString(l.sampleNamed(part.attr("name"), "", part.qname(t), 0))
			}
		}
	}

	env, contentType := envSOAP11, "text/xml; charset=utf-8"
	headers := map[string]string{"SOAPAction": `"` + action + `"`}
	if version == 12 {
		env, contentType = envSOAP12, `application/soap+xml; charset=utf-8; action="`+action+`"`
		headers = nil
	}
	envelope := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="` + env + `"><soap:Body>` +
		payload.String() + `</soap:Body></soap:Envelope>`
	pts := inject.FromRequest("POST", endpoint, contentType, envelope, headers, "wsdl:"+name)
	if len(pts) == 0 {
		return nil, "no parameters"
	}
	for i := range pts {
		pts[i].Name = strings.TrimPrefix(pts[i].Name, "Envelope/Body/")
		pts[i].ReadOnly = readOnlyOp.MatchString(name)
		pts[i].Context = []string{name}
	}
	return pts, ""
}

// sampleElement writes a sample instance of a global element.
func (l *loader) sampleElement(q xml.Name, depth int) string {
	d := l.schemas.elements[q]
	if d == nil || depth > maxDepth {
		return ""
	}
	return l.sampleDecl(d.n, q.Local, d.namespace, d, depth)
}

// sampleNamed writes an element named name of type t (a built-in type or a
// named one).
func (l *loader) sampleNamed(name, ns string, t xml.Name, depth int) string {
	open, closeTag := elementTags(name, ns)
	if t.Space == nsXSD || t.Space == "" {
		return open + xmlEscape(sampleValue(t.Local)) + closeTag
	}
	d := l.schemas.types[t]
	if d == nil {
		return open + "sample" + closeTag
	}
	return open + l.typeContent(d.n, d, depth+1) + closeTag
}

// sampleDecl writes an element declaration (global or local).
func (l *loader) sampleDecl(el *node, name, ns string, d *schemaDecl, depth int) string {
	if ref := el.attr("ref"); ref != "" {
		return l.sampleElement(el.qname(ref), depth+1)
	}
	if t := el.attr("type"); t != "" {
		return l.sampleNamed(name, ns, el.qname(t), depth)
	}
	open, closeTag := elementTags(name, ns)
	for _, c := range el.children {
		if c.name.Space == nsXSD && (c.name.Local == "complexType" || c.name.Local == "simpleType") {
			return open + l.typeContent(c, d, depth+1) + closeTag
		}
	}
	return open + "sample" + closeTag
}

// typeContent writes a type's content: child elements, or a value.
func (l *loader) typeContent(t *node, d *schemaDecl, depth int) string {
	if depth > maxDepth {
		return ""
	}
	if t.name.Local == "simpleType" {
		rs := t.kids(nsXSD, "restriction")
		if len(rs) == 0 {
			return "sample"
		}
		if es := rs[0].kids(nsXSD, "enumeration"); len(es) > 0 {
			return xmlEscape(es[0].attr("value"))
		}
		return xmlEscape(sampleValue(rs[0].qname(rs[0].attr("base")).Local))
	}
	var b strings.Builder
	var walk func(n *node)
	walk = func(n *node) {
		for _, c := range n.children {
			if c.name.Space != nsXSD {
				continue
			}
			switch c.name.Local {
			case "sequence", "all":
				walk(c)
			case "choice":
				if len(c.children) > 0 {
					walk(&node{children: c.children[:1], ns: c.ns})
				}
			case "element":
				ns := ""
				if d != nil && d.qualified {
					ns = d.namespace
				}
				name := c.attr("name")
				if name == "" && c.attr("ref") != "" {
					b.WriteString(l.sampleElement(c.qname(c.attr("ref")), depth+1))
					continue
				}
				b.WriteString(l.sampleDecl(c, name, ns, d, depth+1))
			case "complexContent", "simpleContent":
				for _, ext := range append(c.kids(nsXSD, "extension"), c.kids(nsXSD, "restriction")...) {
					base := ext.qname(ext.attr("base"))
					if base.Space == nsXSD {
						b.WriteString(xmlEscape(sampleValue(base.Local)))
					} else if bd := l.schemas.types[base]; bd != nil && c.name.Local == "complexContent" {
						b.WriteString(l.typeContent(bd.n, bd, depth+1))
					}
					walk(ext)
				}
			}
		}
	}
	walk(t)
	return b.String()
}

// elementTags returns an element's tags, declaring its namespace when it
// has one.
func elementTags(name, ns string) (string, string) {
	if ns == "" {
		return "<" + name + ">", "</" + name + ">"
	}
	return `<m:` + name + ` xmlns:m="` + xmlEscape(ns) + `">`, "</m:" + name + ">"
}

// sampleValue is a plausible value of a built-in XML Schema type.
func sampleValue(t string) string {
	switch t {
	case "int", "integer", "long", "short", "byte", "nonNegativeInteger", "positiveInteger", "unsignedInt",
		"unsignedLong", "unsignedShort", "unsignedByte":
		return "1"
	case "decimal", "float", "double":
		return "1.5"
	case "boolean":
		return "true"
	case "date":
		return "2026-01-01"
	case "dateTime":
		return "2026-01-01T00:00:00Z"
	case "time":
		return "00:00:00"
	case "anyURI":
		return "https://example.com/"
	case "base64Binary":
		return "c2FtcGxl"
	case "hexBinary":
		return "00"
	case "guid":
		return "00000000-0000-0000-0000-000000000000"
	}
	return "sample"
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// String describes the document briefly.
func (w *WSDL) String() string {
	return fmt.Sprintf("WSDL %s (%d operations, %d points)", w.Name, w.Operations, len(w.Points))
}
