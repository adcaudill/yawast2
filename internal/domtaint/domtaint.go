// Package domtaint finds DOM-based XSS and open redirect candidates in
// JavaScript by static taint analysis: it tracks values read from the URL
// (location.hash, location.search, document.URL, document.referrer,
// window.name, ...) through variables, string operations, and
// URL/URLSearchParams to sinks that interpret them as HTML or script
// (innerHTML, document.write, eval, jQuery's html(), ...) or navigate to
// them (location, location.assign, window.open).
//
// The analysis is intraprocedural and flow-insensitive: a variable is
// tainted if any assignment to it is, identifiers are resolved by scope, and
// calls to functions defined in the script are not followed. Encoding
// functions (encodeURIComponent, DOMPurify.sanitize, ...) and numeric
// conversions remove taint. Results are leads to confirm, not proof.
package domtaint

import (
	"bytes"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Kinds of flow.
const (
	KindXSS      = "xss"
	KindRedirect = "redirect"
)

// Flow is a path from a URL source to a sink.
type Flow struct {
	Kind   string // KindXSS or KindRedirect
	Sink   string // e.g. "innerHTML", "document.write", "eval", "location"
	Source string // e.g. "location.hash"
	Code   string // the sink expression, as JavaScript
}

// maxCode bounds Flow.Code.
const maxCode = 240

// Analyze parses src and returns its flows. Scripts that do not parse (as a
// script or a module) return nil.
func Analyze(src string) []Flow {
	ast, err := js.Parse(parse.NewInputString(src), js.Options{})
	if err != nil {
		return nil
	}
	a := &analyzer{taint: map[*js.Var]string{}, seen: map[string]bool{}}
	js.Walk(collector{a}, ast)
	for range 10 { // propagate to a fixpoint
		changed := false
		for _, as := range a.assigns {
			if _, done := a.taint[as.v]; done {
				continue
			}
			if s := a.source(as.e); s != "" {
				a.taint[as.v] = s
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	js.Walk(sinkFinder{a}, ast)
	return a.flows
}

// canonical follows a variable's links (uses in nested scopes are linked to
// the declaration) to the variable itself.
func canonical(v *js.Var) *js.Var {
	for i := 0; v.Link != nil && i < 64; i++ {
		v = v.Link
	}
	return v
}

type assign struct {
	v *js.Var
	e js.IExpr
}

type analyzer struct {
	assigns []assign
	taint   map[*js.Var]string
	flows   []Flow
	seen    map[string]bool
}

// collector records assignments to variables.
type collector struct{ a *analyzer }

func (c collector) Enter(n js.INode) js.IVisitor {
	switch x := n.(type) {
	case *js.BindingElement:
		if v, ok := x.Binding.(*js.Var); ok && x.Default != nil {
			c.a.assigns = append(c.a.assigns, assign{canonical(v), x.Default})
		}
	case *js.BinaryExpr:
		if v, ok := x.X.(*js.Var); ok && (x.Op == js.EqToken || x.Op == js.AddEqToken || x.Op == js.OrEqToken || x.Op == js.NullishEqToken) {
			c.a.assigns = append(c.a.assigns, assign{canonical(v), x.Y})
		}
	}
	return c
}

func (collector) Exit(js.INode) {}

// path renders a member chain on a global ("window.location.hash"), with
// window/self/top/globalThis prefixes removed; "" if e is not one.
func path(e js.IExpr) string {
	var parts []string
	for {
		switch x := e.(type) {
		case *js.Var:
			if canonical(x).Decl != js.NoDecl {
				return ""
			}
			parts = append(parts, string(x.Data))
			for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
				parts[i], parts[j] = parts[j], parts[i]
			}
			for len(parts) > 1 && (parts[0] == "window" || parts[0] == "self" || parts[0] == "top" || parts[0] == "globalThis" ||
				parts[0] == "parent") {
				parts = parts[1:]
			}
			return strings.Join(parts, ".")
		case *js.DotExpr:
			parts = append(parts, x.Y.String())
			e = x.X
		case *js.GroupExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// sources are URL-derived values an attacker controls through a link.
var sources = map[string]bool{
	"location.hash": true, "location.search": true, "location.href": true, "location.pathname": false,
	"document.location.hash": true, "document.location.search": true, "document.location.href": true,
	"document.URL": true, "document.documentURI": true, "document.baseURI": true, "document.referrer": true,
	"location": false,
}

// sanitizers return values safe for HTML and URL sinks.
var sanitizers = map[string]bool{
	"encodeURIComponent": true, "encodeURI": true, "escape": true, "parseInt": true, "parseFloat": true,
	"Number": true, "Boolean": true, "DOMPurify.sanitize": true, "Math.floor": true, "Math.round": true,
	"isNaN": true, "_.escape": true, "escapeHtml": true, "escapeHTML": true, "htmlEscape": true, "sanitize": true,
	"encodeHTML": true, "he.encode": true,
}

// passthrough functions return their argument's data.
var passthrough = map[string]bool{
	"decodeURIComponent": true, "decodeURI": true, "unescape": true, "String": true, "atob": true,
	"JSON.parse": true, "JSON.stringify": false,
}

// stringMethods return (part of) their receiver's data.
var stringMethods = map[string]bool{
	"slice": true, "substring": true, "substr": true, "replace": true, "replaceAll": true, "split": true,
	"trim": true, "trimStart": true, "trimEnd": true, "toLowerCase": true, "toUpperCase": true, "concat": true,
	"get": true, "getAll": true, "join": true, "pop": true, "shift": true, "at": true, "toString": true,
	"match": true, "exec": true, "valueOf": true, "padStart": true, "padEnd": true, "normalize": true,
}

// source returns the URL source e carries, or "".
func (a *analyzer) source(e js.IExpr) string {
	switch x := e.(type) {
	case *js.Var:
		if p := path(x); p == "location" {
			return "location" // the whole location, which converts to its href
		}
		return a.taint[canonical(x)]
	case *js.DotExpr:
		p := path(x)
		if sources[p] {
			return p
		}
		if p == "document.location" || p == "location" {
			return "location"
		}
		if p == "name" && x.Y.String() == "name" { // window.name (not a bare global "name")
			if v, ok := x.X.(*js.Var); ok && (string(v.Data) == "window" || string(v.Data) == "self") {
				return "window.name"
			}
		}
		if strings.HasPrefix(p, "document.location.") || strings.HasPrefix(p, "location.") {
			return "" // other parts (host, protocol) are not attacker-controlled
		}
		prop := x.Y.String()
		if prop == "length" {
			return ""
		}
		base := a.source(x.X)
		if base == "location" { // a variable holding the location object
			if prop == "hash" || prop == "search" || prop == "href" {
				return "location." + prop
			}
			return ""
		}
		return base
	case *js.IndexExpr:
		return a.source(x.X)
	case *js.GroupExpr:
		return a.source(x.X)
	case *js.CommaExpr:
		if len(x.List) > 0 {
			return a.source(x.List[len(x.List)-1])
		}
	case *js.CondExpr:
		if s := a.source(x.X); s != "" {
			return s
		}
		return a.source(x.Y)
	case *js.BinaryExpr:
		switch x.Op {
		case js.AddToken, js.OrToken, js.AndToken, js.NullishToken:
			if s := a.source(x.X); s != "" {
				return s
			}
			return a.source(x.Y)
		case js.EqToken, js.AddEqToken:
			return a.source(x.Y)
		}
	case *js.TemplateExpr:
		for _, part := range x.List {
			if s := a.source(part.Expr); s != "" {
				return s
			}
		}
	case *js.ArrayExpr:
		for _, el := range x.List {
			if s := a.source(el.Value); s != "" {
				return s
			}
		}
	case *js.NewExpr:
		if p := path(x.X); (p == "URL" || p == "URLSearchParams") && x.Args != nil && len(x.Args.List) > 0 {
			return a.source(x.Args.List[0].Value)
		}
	case *js.CallExpr:
		callee := path(x.X)
		if sanitizers[callee] || strings.HasSuffix(callee, ".sanitize") {
			return ""
		}
		if passthrough[callee] {
			return a.firstArg(x)
		}
		if dot, ok := x.X.(*js.DotExpr); ok && stringMethods[dot.Y.String()] {
			return a.source(dot.X)
		}
	}
	return ""
}

func (a *analyzer) firstArg(c *js.CallExpr) string {
	for _, arg := range c.Args.List {
		if s := a.source(arg.Value); s != "" {
			return s
		}
	}
	return ""
}

func (a *analyzer) arg(c *js.CallExpr, i int) string {
	if i < len(c.Args.List) {
		return a.source(c.Args.List[i].Value)
	}
	return ""
}

func render(n js.INode) string {
	var b bytes.Buffer
	n.JS(&b)
	s := b.String()
	if len(s) > maxCode {
		s = s[:maxCode] + "..."
	}
	return s
}

func (a *analyzer) add(kind, sink, src string, n js.INode) {
	code := render(n)
	k := kind + "|" + sink + "|" + code
	if a.seen[k] {
		return
	}
	a.seen[k] = true
	a.flows = append(a.flows, Flow{Kind: kind, Sink: sink, Source: src, Code: code})
}

var htmlProps = map[string]bool{"innerHTML": true, "outerHTML": true, "srcdoc": true}

// jQueryHTMLMethods interpret strings as HTML on a jQuery object.
var jQueryHTMLMethods = map[string]bool{
	"html": true, "append": true, "prepend": true, "after": true, "before": true, "replaceWith": true,
	"wrap": true, "wrapAll": true, "wrapInner": true, "appendTo": false,
}

// isJQuery reports whether e looks like a jQuery object: $(...), jQuery(...),
// or a variable named $something.
func isJQuery(e js.IExpr) bool {
	switch x := e.(type) {
	case *js.CallExpr:
		if v, ok := x.X.(*js.Var); ok && (string(v.Data) == "$" || string(v.Data) == "jQuery") {
			return true
		}
		if d, ok := x.X.(*js.DotExpr); ok {
			return isJQuery(d.X) // chained: $(x).find(y)
		}
	case *js.Var:
		return strings.HasPrefix(string(x.Data), "$") && len(x.Data) > 1
	}
	return false
}

// scriptAttrs take URLs that run javascript: script (or HTML, for srcdoc).
var scriptAttrs = map[string]bool{"href": true, "src": true, "action": true, "formaction": true, "srcdoc": true,
	"data": true, "xlink:href": true}

// attackerURL reports whether a redirect from source s can go anywhere: a
// navigation to the page's own full URL (location.href, often with the
// fragment stripped) only reloads it.
func attackerURL(s string) bool {
	return s != "" && s != "location" && s != "location.href" && s != "document.location.href" && s != "document.URL"
}

func isLocation(p string) bool {
	return p == "location" || p == "location.href" || p == "document.location" || p == "document.location.href"
}

type sinkFinder struct{ a *analyzer }

func (f sinkFinder) Enter(n js.INode) js.IVisitor {
	a := f.a
	switch x := n.(type) {
	case *js.BinaryExpr:
		if x.Op != js.EqToken && x.Op != js.AddEqToken {
			break
		}
		src := a.source(x.Y)
		if src == "" {
			break
		}
		if dot, ok := x.X.(*js.DotExpr); ok && htmlProps[dot.Y.String()] {
			a.add(KindXSS, dot.Y.String(), src, x)
		} else if isLocation(path(x.X)) && attackerURL(src) {
			a.add(KindRedirect, "location", src, x)
		}
	case *js.CallExpr:
		callee := path(x.X)
		switch callee {
		case "document.write", "document.writeln":
			if s := a.firstArg(x); s != "" {
				a.add(KindXSS, callee, s, x)
			}
		case "eval", "setTimeout", "setInterval", "Function", "execScript", "setImmediate":
			if s := a.arg(x, 0); s != "" {
				a.add(KindXSS, callee, s, x)
			}
		case "location.assign", "location.replace", "document.location.assign", "document.location.replace", "open":
			if s := a.arg(x, 0); attackerURL(s) {
				a.add(KindRedirect, callee, s, x)
			}
		case "$", "jQuery":
			if s := a.arg(x, 0); s != "" {
				a.add(KindXSS, callee+"()", s, x)
			}
		}
		if dot, ok := x.X.(*js.DotExpr); ok {
			method := dot.Y.String()
			switch {
			case method == "setAttribute" && len(x.Args.List) >= 2:
				lit, ok := x.Args.List[0].Value.(*js.LiteralExpr)
				if !ok {
					break
				}
				name := strings.ToLower(strings.Trim(string(lit.Data), `"'`))
				if !scriptAttrs[name] && !strings.HasPrefix(name, "on") {
					break
				}
				if s := a.arg(x, 1); s != "" {
					a.add(KindXSS, "setAttribute("+name+")", s, x)
				}
			case method == "insertAdjacentHTML":
				if s := a.arg(x, 1); s != "" {
					a.add(KindXSS, method, s, x)
				}
			case method == "createContextualFragment":
				if s := a.arg(x, 0); s != "" {
					a.add(KindXSS, method, s, x)
				}
			case jQueryHTMLMethods[method] && (method == "html" || isJQuery(dot.X)):
				if s := a.arg(x, 0); s != "" {
					a.add(KindXSS, "jQuery "+method+"()", s, x)
				}
			}
		}
	case *js.NewExpr:
		if path(x.X) == "Function" && x.Args != nil {
			for _, arg := range x.Args.List {
				if s := a.source(arg.Value); s != "" {
					a.add(KindXSS, "Function", s, x)
					break
				}
			}
		}
	}
	return f
}

func (sinkFinder) Exit(js.INode) {}
