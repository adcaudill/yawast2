// Package domtaint finds DOM-based XSS and open redirect candidates in
// JavaScript by static taint analysis: it tracks values read from the URL
// (location.hash, location.search, document.URL, document.referrer,
// window.name, ...), and the data of web messages whose handler never
// checks the sender, through variables, string operations, and
// URL/URLSearchParams to sinks that interpret them as HTML or script
// (innerHTML, document.write, eval, jQuery's html(), ...), navigate to them
// (location, location.assign, window.open), or store them where they
// matter: cookies, Web Storage, a WebSocket's URL, and document.domain.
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
	KindXSS       = "xss"
	KindRedirect  = "redirect"
	KindCookie    = "cookie"          // document.cookie
	KindStorage   = "storage"         // localStorage, sessionStorage
	KindWebSocket = "websocket-url"   // new WebSocket(url), with the host attacker-chosen
	KindDomain    = "document-domain" // document.domain
	// KindClobber is a global the script reads with a fallback
	// (window.config || {}), reaching a sink: an element with that id or
	// name, in markup an attacker can inject (DOM clobbering), supplies it.
	KindClobber = "dom-clobbering"
)

// clobberPrefix marks a clobberable source: "clobber:window.config".
const clobberPrefix = "clobber:"

// knownGlobals are globals browsers or common libraries define, which an
// element can't clobber (or which aren't the page's own configuration).
var knownGlobals = map[string]bool{
	"location": true, "document": true, "navigator": true, "history": true, "console": true, "localStorage": true,
	"sessionStorage": true, "performance": true, "screen": true, "crypto": true, "fetch": true, "JSON": true,
	"Math": true, "Promise": true, "Symbol": true, "Intl": true, "jQuery": true, "$": true, "_": true,
	"dataLayer": true, "gtag": true, "ga": true, "requestAnimationFrame": true, "matchMedia": true,
	"getComputedStyle": true, "innerWidth": true, "innerHeight": true, "devicePixelRatio": true, "opener": true,
	"parent": true, "top": true, "self": true, "frames": true, "origin": true, "name": true, "body": true,
	"head": true, "documentElement": true, "cookie": true, "readyState": true, "currentScript": true,
	"activeElement": true, "title": true, "domain": true, "referrer": true, "URL": true, "forms": true,
	"images": true, "links": true, "scripts": true, "defaultView": true, "fonts": true, "hidden": true,
}

// clobberable returns the global a fallback expression's left side reads
// on window or document (window.config, document.settings), when an
// element could supply it; "" otherwise.
func (a *analyzer) clobberable(e js.IExpr) string {
	dot, ok := e.(*js.DotExpr)
	if !ok {
		return ""
	}
	root, ok := dot.X.(*js.Var)
	if !ok || canonical(root).Decl != js.NoDecl {
		return ""
	}
	r, name := string(root.Data), dot.Y.String()
	if (r != "window" && r != "document" && r != "self") || knownGlobals[name] || a.globals[name] {
		return ""
	}
	return r + "." + name
}

// SourceMessage is the source of a web message's data, in a handler that
// never checks the message's origin or source.
const SourceMessage = "message.data"

// Flow is a path from a URL source to a sink.
type Flow struct {
	Kind   string // KindXSS, KindRedirect, KindCookie, ...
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
	a := &analyzer{taint: map[*js.Var]string{}, seen: map[string]bool{}, messages: map[*js.Var]bool{}, globals: map[string]bool{}}
	// Top-level var and function declarations are properties of window,
	// which an element can't take the place of.
	for _, v := range ast.Declared {
		if v.Decl == js.VariableDecl || v.Decl == js.FunctionDecl {
			a.globals[string(v.Data)] = true
		}
	}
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
	// messages are the event parameters of message handlers that never
	// read the event's origin or source.
	messages map[*js.Var]bool
	globals  map[string]bool // the script's top-level var and function names
}

// collector records assignments to variables.
type collector struct{ a *analyzer }

func (c collector) Enter(n js.INode) js.IVisitor {
	switch x := n.(type) {
	case *js.CallExpr:
		// addEventListener("message", handler)
		if dot, ok := x.X.(*js.DotExpr); ok && dot.Y.String() == "addEventListener" && len(x.Args.List) >= 2 {
			if lit, ok := x.Args.List[0].Value.(*js.LiteralExpr); ok && strings.Trim(string(lit.Data), `"'`) == "message" {
				c.a.messageHandler(x.Args.List[1].Value)
			}
		} else if v, ok := x.X.(*js.Var); ok && string(v.Data) == "addEventListener" && len(x.Args.List) >= 2 {
			if lit, ok := x.Args.List[0].Value.(*js.LiteralExpr); ok && strings.Trim(string(lit.Data), `"'`) == "message" {
				c.a.messageHandler(x.Args.List[1].Value)
			}
		}
	case *js.BindingElement:
		if v, ok := x.Binding.(*js.Var); ok && x.Default != nil {
			c.a.assigns = append(c.a.assigns, assign{canonical(v), x.Default})
		}
	case *js.BinaryExpr:
		if v, ok := x.X.(*js.Var); ok && (x.Op == js.EqToken || x.Op == js.AddEqToken || x.Op == js.OrEqToken || x.Op == js.NullishEqToken) {
			c.a.assigns = append(c.a.assigns, assign{canonical(v), x.Y})
		}
		if x.Op == js.EqToken && path(x.X) == "onmessage" {
			c.a.messageHandler(x.Y)
		}
	}
	return c
}

// messageHandler records a message handler's event parameter, unless the
// handler reads the event's origin or source (a sender check, which the
// analysis doesn't judge).
func (a *analyzer) messageHandler(fn js.IExpr) {
	var params js.Params
	var body js.INode
	switch f := fn.(type) {
	case *js.ArrowFunc:
		params, body = f.Params, &f.Body
	case *js.FuncDecl:
		params, body = f.Params, &f.Body
	default:
		return
	}
	if len(params.List) == 0 {
		return
	}
	ev, ok := params.List[0].Binding.(*js.Var)
	if !ok {
		return
	}
	ev = canonical(ev)
	checker := &senderCheck{ev: ev}
	js.Walk(checker, body)
	if !checker.found {
		a.messages[ev] = true
	}
}

// senderCheck looks for reads of an event's origin or source.
type senderCheck struct {
	ev    *js.Var
	found bool
}

func (s *senderCheck) Enter(n js.INode) js.IVisitor {
	if d, ok := n.(*js.DotExpr); ok {
		if v, ok := d.X.(*js.Var); ok && canonical(v) == s.ev {
			if p := d.Y.String(); p == "origin" || p == "source" {
				s.found = true
			}
		}
	}
	return s
}

func (*senderCheck) Exit(js.INode) {}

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
		if v, ok := x.X.(*js.Var); ok && prop == "data" && a.messages[canonical(v)] {
			return SourceMessage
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
			if x.Op == js.OrToken || x.Op == js.NullishToken {
				if g := a.clobberable(x.X); g != "" {
					return clobberPrefix + g
				}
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
	if strings.HasPrefix(src, clobberPrefix) {
		kind, src = KindClobber, strings.TrimPrefix(src, clobberPrefix)
	}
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
		target := path(x.X)
		switch {
		case target == "document.cookie" && x.Op == js.EqToken:
			a.add(KindCookie, "document.cookie", src, x)
		case target == "document.domain" && x.Op == js.EqToken:
			a.add(KindDomain, "document.domain", src, x)
		case isStorage(x.X):
			a.add(KindStorage, storageName(x.X), src, x)
		default:
			if dot, ok := x.X.(*js.DotExpr); ok && htmlProps[dot.Y.String()] {
				a.add(KindXSS, dot.Y.String(), src, x)
			} else if dot, ok := x.X.(*js.DotExpr); ok && strings.HasPrefix(src, clobberPrefix) &&
				(dot.Y.String() == "src" || dot.Y.String() == "href") {
				// script.src = config.url: a clobbering anchor's href loads
				// the attacker's script.
				a.add(KindClobber, dot.Y.String(), src, x)
			} else if isLocation(target) && attackerURL(src) {
				a.add(KindRedirect, "location", src, x)
			}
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
			case method == "setItem" && (path(dot.X) == "localStorage" || path(dot.X) == "sessionStorage"):
				if s := a.firstArg(x); s != "" {
					a.add(KindStorage, path(dot.X)+".setItem", s, x)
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
		if path(x.X) == "WebSocket" && x.Args != nil && len(x.Args.List) > 0 {
			if s := a.source(x.Args.List[0].Value); s != "" && hostControlled(x.Args.List[0].Value) {
				a.add(KindWebSocket, "WebSocket", s, x)
			}
		}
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

// isStorage reports an assignment target in Web Storage: localStorage.key
// or sessionStorage[key].
func isStorage(e js.IExpr) bool { return storageName(e) != "" }

func storageName(e js.IExpr) string {
	var base js.IExpr
	switch x := e.(type) {
	case *js.DotExpr:
		base = x.X
	case *js.IndexExpr:
		base = x.X
	default:
		return ""
	}
	if p := path(base); p == "localStorage" || p == "sessionStorage" {
		return p
	}
	return ""
}

// hostControlled reports whether a URL expression starts with its tainted
// part, or with only a scheme ("wss://" + host): the tainted value then
// chooses the host, not just the path.
func hostControlled(e js.IExpr) bool {
	prefix, ok := leadingLiteral(e)
	if !ok {
		return true // starts with a non-literal: the tainted value, or something holding it
	}
	if i := strings.Index(prefix, "://"); i >= 0 {
		return i+3 == len(prefix)
	}
	return prefix == "//"
}

// leadingLiteral returns the literal text an expression starts with (a
// string, or a template's head), and whether it starts with one.
func leadingLiteral(e js.IExpr) (string, bool) {
	switch x := e.(type) {
	case *js.LiteralExpr:
		if x.TokenType == js.StringToken {
			return strings.Trim(string(x.Data), "\"'"), true
		}
	case *js.BinaryExpr:
		if x.Op == js.AddToken {
			return leadingLiteral(x.X)
		}
	case *js.TemplateExpr:
		if len(x.List) > 0 {
			return strings.Trim(string(x.List[0].Value), "`${"), true
		}
		return strings.Trim(string(x.Tail), "`"), true
	case *js.GroupExpr:
		return leadingLiteral(x.X)
	}
	return "", false
}
