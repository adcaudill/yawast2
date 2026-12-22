// Package jsapi reads the API calls a web application's scripts make, from
// the scripts themselves: the requests a page sends only when someone
// presses a button, opens a screen, or has a role, which a crawl and a
// rendered page never show.
//
// Clients rarely write a call's URL whole. Mattermost's builds each from
// route helpers ("".concat(this.getUserRoute(t.id),"/patch")), Angular
// services from a base and a resource name (`${this.baseUrl}${this.
// resourceName}/`), Nextcloud's apps from generateUrl and generateOcsUrl.
// Extract evaluates those expressions: string literals, templates,
// concatenation, conditionals, helpers that return a URL, the fields a
// client keeps its base in (and the values its subclasses give them), and
// takes each call's method from the call (http.post, doFetch(u,{method:
// "put"}), $.ajax({type:"DELETE"})). What it can't know (an id, a value
// the user picks) is a {p} placeholder.
//
// It doesn't run the code, and reads minified code as it comes: a call it
// can't follow is left out, not guessed.
package jsapi

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// P is the placeholder for what a path's code doesn't fix: an id, a name.
const P = "{p}"

// Call is a request a script makes: its method and path (absolute, with P
// for each value the code fills in at run time).
type Call struct {
	Method string
	Path   string
	// Guess says the path's base is one the code sets at run time, put
	// here as the API root the code names most ("root") or the site
	// itself ("site"); "" for a path the code builds whole.
	Guess string
}

// Bounds: the values an expression may stand for (a field set by several
// subclasses), how deep helpers call helpers, and the source read.
const (
	maxValues   = 96
	maxDepth    = 10
	maxSource   = 64 << 20
	maxCalls    = 4000
	maxLiteral  = 160
	maxExprSize = 2000
)

// nameRx: the helpers and fields that hold URLs, by name. Only these are
// read, which keeps a minified bundle's thousands of one-letter names out.
var nameRx = regexp.MustCompile(`(?i)url|uri|route|path|endpoint|base|api|resource|href|prefix|root`)

var (
	// A method or function that returns: getUserRoute(t){, async x(e){,
	// function getUrl(t){, getUrl:function(t){.
	methodDef = regexp.MustCompile(`(?:^|[;{},\s)])(?:async\s+|function\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*function\s*)?\(([\w$\s,=.'"]*)\)\s*\{`)
	// An arrow helper: c(this,"getUrl",(t=>...)), getUrl=(t,e)=>..., getUrl:t=>...
	arrowDef = regexp.MustCompile(`(?:"([A-Za-z_$][\w$]*)",\s*\(?|([A-Za-z_$][\w$]*)\s*[:=]\s*)(?:async\s*)?(\(([\w$\s,=.'"]*)\)|[A-Za-z_$][\w$]*)\s*=>`)
	// A field: this.baseUrl=..., c(this,"urlVersion","/api/v4"), apiBaseUrl:"..." in an object.
	thisField  = regexp.MustCompile(`\bthis\.([A-Za-z_$][\w$]*)\s*=[^=>]`)
	babelField = regexp.MustCompile(`\bc\(this,\s*"([A-Za-z_$][\w$]*)",`)
	propField  = regexp.MustCompile(`[{,]\s*"?([A-Za-z_$][\w$]*)"?\s*:\s*`)
	// A constructor storing its parameters (constructor(n,e){this.http=n,this.resourceName=e}).
	ctorDef = regexp.MustCompile(`\bconstructor\(([\w$\s,=]*)\)\s*\{`)
	// super(e,"documents"): what a subclass passes its parent's constructor.
	superCall = regexp.MustCompile(`\bsuper\(`)
	// class X extends Y{ ... }
	classDef = regexp.MustCompile(`\bclass\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.]*))?\s*\{`)
	// The names that say a property is a base: apiBaseUrl, urlPrefix.
	baseRx = regexp.MustCompile(`(?i)base|api|root|prefix|endpoint|resource`)
	// Call sites.
	verbCall  = regexp.MustCompile(`\.(get|post|put|patch|delete|head)\(`)
	fetchCall = regexp.MustCompile(`(?:^|[^\w$.])fetch\(|\.(?:doFetch[\w$]*|fetch|request|ajax|sendRequest)\(`)
	xhrOpen   = regexp.MustCompile(`\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,`)
	methodOpt = regexp.MustCompile(`(?i)\b(?:method|type)\s*:\s*["'](get|post|put|patch|delete|head)["']`)
	urlOpt    = regexp.MustCompile(`\burl\s*:\s*`)
	// A call of a helper by name, as minified code writes it:
	// (0,o.generateUrl)("/apps/x"), Object(l.KT)("apps/y"), OC.generateUrl(...).
	namedCall = regexp.MustCompile(`^(?:\(0,\s*|Object\()?(?:[\w$]+\.)*([\w$]+)\)?\(`)
	// A webpack module's exports: n.d(t,{Jv:()=>r,KT:()=>o}).
	exportMap  = regexp.MustCompile(`\.d\([\w$]+,\{((?:\s*"?[\w$]+"?\s*:\s*\(\)\s*=>\s*[\w$]+\s*,?)+)\}\)`)
	importCall = regexp.MustCompile(`\b([\w$]+)\s*=\s*[\w$]+\((\d+)\)`)
	exportPair = regexp.MustCompile(`"?([\w$]+)"?\s*:\s*\(\)\s*=>\s*([\w$]+)`)
	// {id} in Nextcloud's generateUrl paths, :id in routes.
	namedParam = regexp.MustCompile(`\{[\w$]+\}|:[A-Za-z_]\w*`)
	ident      = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	member     = regexp.MustCompile(`^(?:this|[A-Za-z_$][\w$]*)(?:\.[A-Za-z_$][\w$]*)*\.([A-Za-z_$][\w$]*)$`)
	helperCall = regexp.MustCompile(`^(?:this\.|[A-Za-z_$][\w$]*\.)?([A-Za-z_$][\w$]*)\(`)
	segment    = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,40}$`)
)

// def is a helper: its parameters and the expression it returns.
type def struct {
	params []string
	expr   string
}

// resolver holds what the source defines.
type resolver struct {
	src      string
	helpers  map[string][]def
	fields   map[string][]fieldDef // a field's assigned expressions
	cache    map[string][]string   // a field's values, by class and name
	busy     map[string]bool
	classes  []class
	children map[int][]int
	// router: the names of Nextcloud's URL helpers (@nextcloud/router), as
	// written and as a bundle exports them minified (KT for
	// generateOcsUrl), by what they build: "ocs", "index", "remote".
	router map[string]string
	// exports: a webpack module's exported names and the locals they stand
	// for (K2: ApiV3ResourceCollection; Z: many, one module's each).
	exports map[string][]string
	// at is the call site being read: where a local the call names (const
	// s=...; post(s)) is looked for, before it.
	at    int
	decls map[string]*regexp.Regexp
	// roots: the API roots the source names whole ("/api/v3"), for paths
	// built on a base the code passes from object to object.
	roots []string
}

// fieldDef is an expression assigned to a field, in a class (its index;
// -1: an object's property, or code outside a class).
type fieldDef struct {
	cls  int
	expr string
	env  map[string][]string // the constructor's parameters, as a subclass gives them
}

// Extract returns the API calls the scripts make, sorted by path and
// method. Only paths on the site itself (absolute, or full URLs on no
// other host than one of the scripts') are kept.
func Extract(scripts [][]byte) []Call {
	var b strings.Builder
	for _, s := range scripts {
		if b.Len()+len(s) > maxSource {
			break
		}
		b.Write(s)
		b.WriteString("\n;\n")
	}
	r := &resolver{src: b.String(), helpers: map[string][]def{}, fields: map[string][]fieldDef{},
		cache: map[string][]string{}, busy: map[string]bool{}, children: map[int][]int{},
		decls:  map[string]*regexp.Regexp{},
		router: map[string]string{"generateUrl": "index", "generateOcsUrl": "ocs", "generateRemoteUrl": "remote"}}
	r.readDefs()
	seen := map[Call]bool{}
	var out []Call
	put := func(method, v, guess string) {
		p, ok := clean(v)
		if !ok {
			return
		}
		k := Call{Method: method, Path: p}
		if !seen[k] && len(out) < maxCalls {
			seen[k] = true
			out = append(out, Call{Method: method, Path: p, Guess: guess})
		}
	}
	add := func(method string, vals []string) {
		for _, v := range vals {
			put(method, v, "")
			// {p}/memberships: a base passed from object to object (an
			// API client's resources), or set at run time (LiteLLM's
			// proxyBaseUrl, the site itself): on the API root the code
			// names most, and on the site.
			if rest, ok := strings.CutPrefix(v, P+"/"); ok && !strings.HasPrefix(rest, P) {
				for _, root := range r.roots {
					put(method, root+"/"+rest, "root")
				}
				put(method, "/"+rest, "site")
			}
		}
	}
	src := r.src
	for _, m := range verbCall.FindAllStringSubmatchIndex(src, -1) {
		args := callArgs(src, m[1]-1)
		if len(args) == 0 {
			continue
		}
		r.at = m[0]
		add(strings.ToUpper(src[m[2]:m[3]]), r.eval(args[0], nil, classAt(r.classes, m[0]), 0))
	}
	for _, m := range fetchCall.FindAllStringIndex(src, -1) {
		args := callArgs(src, m[1]-1)
		if len(args) == 0 {
			continue
		}
		first := strings.TrimSpace(args[0])
		method, u := "GET", first
		opts := ""
		if strings.HasPrefix(first, "{") {
			// $.ajax({url:..., type:"POST"}), request({url, method}).
			opts = first
			um := urlOpt.FindStringIndex(first)
			if um == nil {
				continue
			}
			u = first[um[1]:exprEnd(first, um[1])]
		} else if len(args) > 1 {
			opts = args[1]
		}
		if mm := methodOpt.FindStringSubmatch(opts); mm != nil {
			method = strings.ToUpper(mm[1])
		}
		r.at = m[0]
		add(method, r.eval(u, nil, classAt(r.classes, m[0]), 0))
	}
	for _, m := range xhrOpen.FindAllStringSubmatchIndex(src, -1) {
		args := callArgs(src, strings.LastIndexByte(src[:m[1]], '('))
		if len(args) < 2 {
			continue
		}
		r.at = m[0]
		add(src[m[2]:m[3]], r.eval(args[1], nil, classAt(r.classes, m[0]), 0))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// callArgs returns the arguments of the call whose '(' is at src[open].
func callArgs(src string, open int) []string {
	if open < 0 || open >= len(src) || src[open] != '(' {
		return nil
	}
	end := matchClose(src, open)
	if end-open > maxExprSize*4 {
		end = open + maxExprSize*4
	}
	inner := src[open+1 : max(open+1, end-1)]
	var out []string
	for _, a := range splitTop(inner, ',') {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// readDefs collects the helpers and fields whose names say they hold URLs.
func (r *resolver) readDefs() {
	src := r.src
	r.readExports()
	r.readRouter()
	r.readRoots()
	for _, m := range methodDef.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		if !nameRx.MatchString(name) || isKeyword(name) {
			continue
		}
		open := m[1] - 1
		body := src[open+1 : max(open+1, matchClose(src, open)-1)]
		if e := returned(body); e != "" {
			r.helpers[name] = append(r.helpers[name], def{params: params(src[m[4]:m[5]]), expr: e})
		}
	}
	for _, m := range arrowDef.FindAllStringSubmatchIndex(src, -1) {
		name := ""
		if m[2] >= 0 {
			name = src[m[2]:m[3]]
		} else if m[4] >= 0 {
			name = src[m[4]:m[5]]
		}
		if name == "" || !nameRx.MatchString(name) {
			continue
		}
		ps := src[m[6]:m[7]]
		if m[8] >= 0 {
			ps = src[m[8]:m[9]]
		}
		rest := strings.TrimLeft(src[m[1]:], " ")
		var e string
		if strings.HasPrefix(rest, "{") {
			e = returned(rest[1:max(1, matchClose(rest, 0)-1)])
		} else {
			e = rest[:exprEnd(rest, 0)]
		}
		if e != "" && len(e) <= maxExprSize {
			r.helpers[name] = append(r.helpers[name], def{params: params(ps), expr: e})
		}
	}
	r.classes = readClasses(src, r.exports)
	for i, c := range r.classes {
		if c.up >= 0 {
			r.children[c.up] = append(r.children[c.up], i)
		}
	}
	for _, m := range thisField.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		if nameRx.MatchString(name) {
			start := m[1] - 1
			r.addField(classAt(r.classes, m[0]), name, src[start:exprEnd(src, start)])
		}
	}
	for _, m := range babelField.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		if nameRx.MatchString(name) {
			e := src[m[1]:exprEnd(src, m[1])]
			if !strings.Contains(e, "=>") && !strings.HasPrefix(strings.TrimSpace(e), "function") {
				r.addField(classAt(r.classes, m[0]), name, e)
			}
		}
	}
	// An object's property, where its name says it's a base (a menu's
	// items have url: and path: properties too): only a literal, or a
	// literal joined to something (apiBaseUrl:document.baseURI+"api/").
	for _, m := range propField.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		if !baseRx.MatchString(name) {
			continue
		}
		e := src[m[1]:exprEnd(src, m[1])]
		if t := strings.TrimSpace(e); t != "" && (t[0] == '"' || t[0] == '\'' || t[0] == '`' || strings.Contains(t, `+"`)) && !strings.Contains(t, "=>") {
			r.addField(-1, name, e)
		}
	}
	// A constructor that stores a parameter in a URL field: the values its
	// subclasses (and theirs) pass in that place (super(e,"documents")).
	for _, m := range ctorDef.FindAllStringSubmatchIndex(src, -1) {
		owner := classAt(r.classes, m[0])
		if owner < 0 {
			continue
		}
		ps := params(src[m[2]:m[3]])
		open := m[1] - 1
		body := src[open+1 : max(open+1, matchClose(src, open)-1)]
		for _, fm := range thisField.FindAllStringSubmatchIndex(body, -1) {
			name := body[fm[2]:fm[3]]
			if !nameRx.MatchString(name) {
				continue
			}
			v := strings.TrimSpace(body[fm[1]-1 : exprEnd(body, fm[1]-1)])
			if usesParam(v, ps) {
				bind := map[string]int{}
				for i, p := range ps {
					bind[p] = i
				}
				r.passed(owner, ps, bind, nil, name, v, 0)
			}
		}
	}
}

// addField records an expression assigned to a field in a class.
func (r *resolver) addField(cls int, name, e string) {
	e = strings.TrimSpace(e)
	if e == "" || len(e) > maxExprSize || len(r.fields[name]) >= maxValues*4 {
		return
	}
	for _, d := range r.fields[name] {
		if d.cls == cls && d.expr == e && d.env == nil {
			return
		}
	}
	r.fields[name] = append(r.fields[name], fieldDef{cls: cls, expr: e})
}

// passed records, for each subclass of owner, the field name as expr
// (from owner's constructor) gives it, with the constructor's parameters
// (ps) bound to what the subclass passes to super(): a literal
// (super(e,"documents")), or one of the subclass's own parameters, which
// its own subclasses give in turn. bind maps each of ps to its place among
// the current class's constructor's parameters; lits, to a literal given
// above.
func (r *resolver) passed(owner int, ps []string, bind map[string]int, lits map[string]string, name, expr string, depth int) {
	if depth > maxDepth {
		return
	}
	for _, k := range r.children[owner] {
		c := r.classes[k]
		body := r.src[c.start:c.end]
		cm := ctorDef.FindStringSubmatchIndex(body)
		if cm == nil || classAt(r.classes, c.start+cm[0]) != k {
			r.passed(k, ps, bind, lits, name, expr, depth+1) // no constructor of its own: its subclasses call the parent's
			continue
		}
		own := params(body[cm[2]:cm[3]])
		for _, sm := range superCall.FindAllStringIndex(body, -1) {
			args := callArgs(body, sm[1]-1)
			nextBind := map[string]int{}
			nextLits := map[string]string{}
			for p, l := range lits {
				nextLits[p] = l
			}
			for _, p := range ps {
				i, ok := bind[p]
				if !ok || i >= len(args) {
					continue
				}
				a := strings.TrimSpace(args[i])
				if s, ok := unquote(a); ok && segment.MatchString(s) {
					nextLits[p] = s
				} else if j := slices.Index(own, a); j >= 0 {
					nextBind[p] = j
				}
			}
			if len(nextLits) > len(lits) {
				env := map[string][]string{}
				for _, p := range ps {
					env[p] = []string{P}
					if l, ok := nextLits[p]; ok {
						env[p] = []string{l}
					}
				}
				if len(r.fields[name]) < maxValues*4 {
					r.fields[name] = append(r.fields[name], fieldDef{cls: k, expr: expr, env: env})
				}
			}
			if len(nextBind) > 0 {
				r.passed(k, ps, nextBind, nextLits, name, expr, depth+1)
			}
		}
	}
}

// usesParam reports whether expr names one of ps.
func usesParam(expr string, ps []string) bool {
	for _, p := range ps {
		if regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(p) + `(?:$|[^\w$])`).MatchString(expr) {
			return true
		}
	}
	return false
}

// returned returns the expression a function body returns: its return
// statement's, or, for "let i=EXPR; ...; return i", EXPR.
func returned(body string) string {
	i := topReturn(body)
	if i < 0 {
		return ""
	}
	e := strings.TrimSpace(body[i : i+stmtEnd(body[i:])])
	// return a,b,c: the last.
	if parts := splitTop(e, ','); len(parts) > 1 {
		e = strings.TrimSpace(parts[len(parts)-1])
	}
	if ident.MatchString(e) {
		decl := regexp.MustCompile(`(?:let|var|const)\s+` + regexp.QuoteMeta(e) + `\s*=`)
		if dm := decl.FindStringIndex(body); dm != nil {
			init := strings.TrimSpace(body[dm[1] : dm[1]+exprEnd(body[dm[1]:], 0)])
			// i+=`${n}/` after it (an id appended when given): each
			// addition, as a choice between it and nothing.
			grow := regexp.MustCompile(`\b` + regexp.QuoteMeta(e) + `\s*\+=`)
			out := "(" + init + ")"
			for _, gm := range grow.FindAllStringIndex(body[dm[1]:], 8) {
				at := dm[1] + gm[1]
				add := strings.TrimSpace(body[at : at+exprEnd(body[at:], 0)])
				out += "+(" + choiceMark + "?" + add + ":\"\")"
			}
			return out
		}
	}
	if len(e) > maxExprSize {
		return ""
	}
	return e
}

// choiceMark stands for a condition the code tests at run time (whether
// an id was given): a ternary on it is both of its branches.
const choiceMark = "ywChoice"

// stmtEnd returns where the statement starting at s[0] ends: at a
// top-level ';' or a closing bracket it didn't open.
func stmtEnd(s string) int {
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			j = matchClose(s, j) - 1
		case ')', ']', '}', ';':
			return j
		}
	}
	return len(s)
}

// topReturn returns where the first return statement at the top of body
// starts its expression, or -1.
func topReturn(body string) int {
	for j := 0; j < len(body); j++ {
		switch body[j] {
		case '"', '\'', '`':
			j = skipString(body, j) - 1
		case '(', '[', '{':
			j = matchClose(body, j) - 1
		case 'r':
			if strings.HasPrefix(body[j:], "return") && (j == 0 || !isWord(body[j-1])) && len(body) > j+6 && !isWord(body[j+6]) {
				return j + 6
			}
		}
	}
	return -1
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isKeyword(s string) bool {
	switch s {
	case "if", "for", "while", "switch", "catch", "function", "return", "constructor":
		return true
	}
	return false
}

// params returns a parameter list's names, defaults dropped.
func params(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if i := strings.IndexByte(p, '='); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// eval returns the strings expr may stand for, with P for what isn't known.
func (r *resolver) eval(expr string, env map[string][]string, cls, depth int) []string {
	expr = stripParens(strings.TrimSpace(expr))
	if expr == "" || depth > maxDepth || len(expr) > maxExprSize {
		return []string{P}
	}
	if s, ok := unquote(expr); ok {
		return []string{s}
	}
	if expr[0] == '`' && skipString(expr, 0) == len(expr) {
		return r.template(expr[1:len(expr)-1], env, cls, depth)
	}
	if a, b, ok := ternary(expr); ok {
		return union(r.eval(a, env, cls, depth+1), r.eval(b, env, cls, depth+1))
	}
	if parts := splitTop(expr, '|'); len(parts) > 1 {
		// a||b: the alternatives.
		var vals []string
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				vals = union(vals, r.eval(p, env, cls, depth+1))
			}
		}
		return vals
	}
	if parts := splitPlus(expr); len(parts) > 1 {
		vals := []string{""}
		for _, p := range parts {
			vals = product(vals, r.eval(p, env, cls, depth+1))
		}
		return vals
	}
	// "".concat(a,b).concat(c)
	if i := strings.Index(expr, ".concat("); i > 0 {
		vals := r.eval(expr[:i], env, cls, depth+1)
		rest := expr[i:]
		for strings.HasPrefix(rest, ".concat(") {
			open := len(".concat")
			end := matchClose(rest, open)
			for _, a := range splitTop(rest[open+1:max(open+1, end-1)], ',') {
				vals = product(vals, r.eval(a, env, cls, depth+1))
			}
			rest = rest[end:]
		}
		if strings.TrimSpace(rest) == "" {
			return vals
		}
		return []string{P}
	}
	if m := namedCall.FindStringSubmatchIndex(expr); m != nil && r.router[expr[m[2]:m[3]]] != "" && matchClose(expr, m[1]-1) == len(expr) {
		args := callArgs(expr, m[1]-1)
		if len(args) == 0 {
			return []string{P}
		}
		kind := r.router[expr[m[2]:m[3]]]
		var vals []string
		for _, a := range r.eval(args[0], env, cls, depth+1) {
			a = "/" + strings.TrimPrefix(namedParam.ReplaceAllString(a, P), "/")
			switch kind {
			case "index":
				vals = append(vals, "/index.php"+a)
			case "ocs":
				vals = append(vals, "/ocs/v2.php"+a)
			case "remote":
				vals = append(vals, "/remote.php"+a)
			}
		}
		return vals
	}
	if m := helperCall.FindStringSubmatchIndex(expr); m != nil && matchClose(expr, m[1]-1) == len(expr) {
		name := expr[m[2]:m[3]]
		if defs, ok := r.helpers[name]; ok && !r.busy["h:"+name] {
			args := callArgs(expr, m[1]-1)
			r.busy["h:"+name] = true
			var vals []string
			for _, d := range defs {
				sub := map[string][]string{}
				for i, p := range d.params {
					if i < len(args) {
						sub[p] = r.eval(args[i], env, cls, depth+1)
					} else {
						sub[p] = []string{""} // an argument left out: the call without it
					}
				}
				vals = union(vals, r.eval(d.expr, sub, cls, depth+1))
			}
			r.busy["h:"+name] = false
			return vals
		}
		switch name {
		case "encodeURIComponent", "encodeURI", "String":
			return []string{P}
		}
		return []string{P}
	}
	switch expr {
	case "document.baseURI", "location.pathname", "window.location.pathname":
		return []string{"/"}
	case "location.origin", "window.location.origin", "document.location.origin":
		return []string{""}
	}
	if ident.MatchString(expr) {
		if v, ok := env[expr]; ok {
			return v
		}
		if env == nil {
			if e := r.local(expr); e != "" {
				return r.eval(e, nil, cls, depth+1)
			}
		}
		return []string{P}
	}
	if m := member.FindStringSubmatch(expr); m != nil {
		scope := -1
		if strings.HasPrefix(expr, "this.") && strings.Count(expr, ".") == 1 {
			scope = cls
		}
		if v := r.field(m[1], scope, depth); v != nil {
			return v
		}
	}
	return []string{P}
}

// field returns the values a field may hold: for this.X in a class, what
// the class (or the nearest parent that sets it) assigns, or, where that's
// a constructor's parameter, what its subclasses pass; otherwise every
// value assigned to a field of that name.
func (r *resolver) field(name string, cls, depth int) []string {
	key := strconv.Itoa(cls) + "\x00" + name
	if v, ok := r.cache[key]; ok {
		return v
	}
	defs, ok := r.fields[name]
	if !ok || r.busy["f:"+key] {
		return nil
	}
	r.busy["f:"+key] = true
	defer func() { r.busy["f:"+key] = false }()
	values := func(keep func(fieldDef) bool) []string {
		var vals []string
		for _, d := range defs {
			if !keep(d) {
				continue
			}
			for _, v := range r.eval(d.expr, d.env, cls, depth+1) {
				if v != P {
					vals = union(vals, []string{v})
				}
			}
		}
		return vals
	}
	var vals []string
	if cls >= 0 {
		for c, n := cls, 0; c >= 0 && n < maxDepth && vals == nil; c, n = r.classes[c].up, n+1 {
			vals = values(func(d fieldDef) bool { return d.cls == c })
		}
		if vals == nil {
			below := r.descendants(cls)
			vals = values(func(d fieldDef) bool { return below[d.cls] })
		}
	}
	if vals == nil {
		vals = values(func(fieldDef) bool { return true })
	}
	if len(vals) == 0 {
		vals = []string{P}
	}
	r.cache[key] = vals
	return vals
}

// descendants returns the classes below cls.
func (r *resolver) descendants(cls int) map[int]bool {
	out := map[int]bool{}
	queue := []int{cls}
	for len(queue) > 0 && len(out) < maxClasses {
		c := queue[0]
		queue = queue[1:]
		for _, k := range r.children[c] {
			if !out[k] {
				out[k] = true
				queue = append(queue, k)
			}
		}
	}
	return out
}

// template evaluates a template literal's text.
func (r *resolver) template(body string, env map[string][]string, cls, depth int) []string {
	vals := []string{""}
	for i := 0; i < len(body); {
		if strings.HasPrefix(body[i:], "${") {
			end := matchClose(body, i+1)
			vals = product(vals, r.eval(body[i+2:max(i+2, end-1)], env, cls, depth+1))
			i = end
			continue
		}
		j := strings.Index(body[i:], "${")
		if j < 0 {
			j = len(body) - i
		}
		vals = product(vals, []string{body[i : i+j]})
		i += j
	}
	return vals
}

func product(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			if len(out) >= maxValues {
				return out
			}
			out = append(out, x+y)
		}
	}
	return out
}

func union(a, b []string) []string {
	for _, v := range b {
		if len(a) >= maxValues {
			break
		}
		if !slices.Contains(a, v) {
			a = append(a, v)
		}
	}
	return a
}

var (
	repeatedP = regexp.MustCompile(`(?:\{p\})+`)
	staticExt = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|m?js|html?|mp[34]|webp|scss|less|vue|tsx?|jsx?)$`)
	okPath    = regexp.MustCompile(`^/[\w{}.~:@%+,!*'()$=-]*(?:/[\w{}.~:@%+,!*'()$=-]*)*$`)
)

// clean returns a call's path as a request would have it: absolute, query
// and fragment dropped, placeholders merged; ok is false for what isn't a
// path on the site (another host, a static file, a fragment of text).
func clean(v string) (string, bool) {
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		return "", false // another host, or the site's own named in full: the scan knows its own pages
	}
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || len(v) > maxLiteral {
		return "", false
	}
	if i := strings.IndexAny(v, "?#"); i >= 0 {
		v = v[:i]
	}
	v = repeatedP.ReplaceAllString(v, P)
	// memberships{p}: a query string the code appends, not a segment.
	if strings.HasSuffix(v, P) && len(v) > len(P) && v[len(v)-len(P)-1] != '/' {
		v = strings.TrimSuffix(v, P)
	}
	for strings.Contains(v, "//") {
		v = strings.ReplaceAll(v, "//", "/")
	}
	if !okPath.MatchString(v) || staticExt.MatchString(v) {
		return "", false
	}
	// A path with something of its own besides placeholders.
	lit := strings.Trim(strings.ReplaceAll(v, P, ""), "/")
	if len(lit) < 2 || strings.HasPrefix(v, "/"+P) {
		return "", false
	}
	return v, true
}

// class is a class: its name, its parent's (as written, and the class
// that is: the nearest before it of that name; -1 for none found), and its
// body's extent in the source.
type class struct {
	name, parent string
	up           int
	start, end   int
}

// maxClasses bounds the classes read.
const maxClasses = 20000

// readClasses returns the source's classes, in order, each with its parent
// found: through its module's import when it extends one (i.K2), else the
// nearest class of that name before it, else the only one.
func readClasses(src string, exports map[string][]string) []class {
	var out []class
	type ext struct{ v, key string }
	var parents []ext
	for _, m := range classDef.FindAllStringSubmatchIndex(src, maxClasses) {
		c := class{name: src[m[2]:m[3]], start: m[1] - 1, up: -1}
		e := ext{}
		if m[4] >= 0 {
			c.parent = src[m[4]:m[5]]
			if i := strings.LastIndexByte(c.parent, '.'); i >= 0 {
				e = ext{v: c.parent[:i], key: c.parent[i+1:]}
				c.parent = c.parent[i+1:]
			}
		}
		c.end = matchClose(src, c.start)
		out = append(out, c)
		parents = append(parents, e)
	}
	byName := map[string][]int{}
	for i, c := range out {
		byName[c.name] = append(byName[c.name], i)
	}
	mods := readModules(src)
	start := func(k int) int { return out[k].start }
	for i := range out {
		c := &out[i]
		if c.parent == "" {
			continue
		}
		if e := parents[i]; e.v != "" {
			if l := mods.imported(src, c.start, e.v, e.key); l != "" {
				if k := nearest(byName[l], start, c.start); k >= 0 {
					c.up = k
					continue
				}
			}
		}
		if k := nearest(byName[c.parent], start, c.start); k >= 0 && k != i {
			c.up = k
			continue
		}
		// extends i.K2 with no import found: the class some module
		// exports as K2, where only one class is.
		found := -1
		for _, l := range exports[c.parent] {
			for _, k := range byName[l] {
				if found >= 0 && found != k {
					found = -2
				} else if found != -2 {
					found = k
				}
			}
		}
		if found >= 0 && found != i {
			c.up = found
		}
	}
	return out
}

// nearest returns, of the classes ks (in source order), the last that
// starts before at, else the only one, else -1.
func nearest(ks []int, starts func(int) int, at int) int {
	best := -1
	for _, k := range ks {
		if starts(k) < at {
			best = k
		}
	}
	if best < 0 && len(ks) == 1 {
		return ks[0]
	}
	return best
}

// classAt returns the index of the innermost class whose body holds
// position i, or -1.
func classAt(classes []class, i int) int {
	k := sort.Search(len(classes), func(j int) bool { return classes[j].start > i })
	for j := k - 1; j >= 0; j-- {
		if i < classes[j].end {
			return j
		}
		if k-j > 64 {
			break // far enough back that it can't enclose i
		}
	}
	return -1
}

// routerBody marks what a URL helper's body builds.
var routerBody = []struct {
	kind string
	rx   *regexp.Regexp
}{
	{"ocs", regexp.MustCompile(`"/ocs/v"`)},
	{"remote", regexp.MustCompile(`"/remote\.php/"`)},
	{"index", regexp.MustCompile(`"/index\.php"`)},
}

// maxHelperBody bounds the text read as a helper's definition.
const maxHelperBody = 600

// readRouter learns the minified names a bundle exports Nextcloud's URL
// helpers under: each name in a webpack module's export map whose
// definition, nearby, builds an OCS, index.php, or remote.php URL. A name
// two modules export as different helpers is dropped.
func (r *resolver) readRouter() {
	src := r.src
	kinds := map[string]string{}
	for _, m := range exportMap.FindAllStringSubmatchIndex(src, -1) {
		after := src[m[1]:min(len(src), m[1]+20000)]
		for _, pm := range exportPair.FindAllStringSubmatch(src[m[2]:m[3]], -1) {
			key, local := pm[1], pm[2]
			def := regexp.MustCompile(`(?:[,;{(]\s*|\b(?:const|let|var)\s+)` + regexp.QuoteMeta(local) + `\s*=\s*(?:\([^)]*\)|[\w$]+)\s*=>|\bfunction\s+` + regexp.QuoteMeta(local) + `\s*\(`)
			dm := def.FindStringIndex(after)
			if dm == nil {
				continue
			}
			body := after[dm[1]:min(len(after), dm[1]+maxHelperBody)]
			for _, rb := range routerBody {
				if rb.rx.MatchString(body) {
					if k, ok := kinds[key]; ok && k != rb.kind {
						kinds[key] = "-"
					} else {
						kinds[key] = rb.kind
					}
					break
				}
			}
		}
	}
	for k, v := range kinds {
		if v != "-" && len(k) <= 4 {
			r.router[k] = v
		}
	}
}

// readExports reads webpack modules' export maps.
func (r *resolver) readExports() {
	r.exports = map[string][]string{}
	for _, m := range exportMap.FindAllStringSubmatchIndex(r.src, -1) {
		for _, pm := range exportPair.FindAllStringSubmatch(r.src[m[2]:m[3]], -1) {
			if !slices.Contains(r.exports[pm[1]], pm[2]) && len(r.exports[pm[1]]) < maxValues {
				r.exports[pm[1]] = append(r.exports[pm[1]], pm[2])
			}
		}
	}
}

// apiRoot is an API's root, written whole: "/api/v3", "/rest", "/api".
var apiRoot = regexp.MustCompile(`(?:["'` + "`" + `]|\})(/(?:api|rest)(?:/v\d+(?:\.\d+)?)?)(?:/|["'` + "`" + `])`)

// maxRoots bounds the API roots tried for a path whose base the code
// passes from object to object: the one the code names most (a plugin's
// client names its own beside the app's).
const maxRoots = 1

// readRoots reads the API roots the source names, the most named first.
func (r *resolver) readRoots() {
	counts := map[string]int{}
	for _, m := range apiRoot.FindAllStringSubmatch(r.src, -1) {
		counts[m[1]]++
	}
	for k := range counts {
		r.roots = append(r.roots, k)
	}
	sort.Slice(r.roots, func(i, j int) bool {
		if counts[r.roots[i]] != counts[r.roots[j]] {
			return counts[r.roots[i]] > counts[r.roots[j]]
		}
		return r.roots[i] < r.roots[j]
	})
	// A root that only begins another (/api beside /api/v3) isn't one.
	var roots []string
	for _, x := range r.roots {
		longer := false
		for _, y := range r.roots {
			if strings.HasPrefix(y, x+"/") {
				longer = true
			}
		}
		if !longer {
			roots = append(roots, x)
		}
	}
	r.roots = roots
	if len(r.roots) > maxRoots {
		r.roots = r.roots[:maxRoots]
	}
}

// moduleAt is a webpack module's factory: 67704:(e,t,n)=>{.
var moduleAt = regexp.MustCompile(`(?:^|[{,])\s*"?(\d+)"?\s*:\s*(?:\([\w$,\s]*\)\s*=>|function\s*\([\w$,\s]*\))\s*\{`)

// modules are a bundle's webpack modules: their ids and where each starts
// (its factory's '{'), in source order.
type modules struct {
	starts []int
	byID   map[string]int
}

func readModules(src string) modules {
	m := modules{byID: map[string]int{}}
	for _, x := range moduleAt.FindAllStringSubmatchIndex(src, -1) {
		at := x[1] - 1
		m.starts = append(m.starts, at)
		if _, ok := m.byID[src[x[2]:x[3]]]; !ok {
			m.byID[src[x[2]:x[3]]] = at
		}
	}
	return m
}

// maxModuleHead bounds the start of a module read for its imports and
// exports.
const maxModuleHead = 8000

// imported returns the local name that module v's export key stands for,
// where v is an import (r=n(67704)) in the module holding position at, and
// that module's export map says (n.d(t,{Z:()=>SimpleResourceCollection})).
func (m modules) imported(src string, at int, v, key string) string {
	if !ident.MatchString(v) || len(m.starts) == 0 {
		return ""
	}
	k := sort.SearchInts(m.starts, at) - 1
	if k < 0 {
		return ""
	}
	head := src[m.starts[k]:min(at, m.starts[k]+maxModuleHead)]
	id := ""
	for _, im := range importCall.FindAllStringSubmatch(head, -1) {
		if im[1] == v {
			id = im[2]
		}
	}
	start, ok := m.byID[id]
	if id == "" || !ok {
		return ""
	}
	body := src[start:min(len(src), start+maxModuleHead)]
	if em := exportMap.FindStringSubmatch(body); em != nil {
		for _, pm := range exportPair.FindAllStringSubmatch(em[1], -1) {
			if pm[1] == key {
				return pm[2]
			}
		}
	}
	return ""
}

// maxLocalLookBack bounds how far before a call a local it names is looked
// for.
const maxLocalLookBack = 3000

// local returns the expression a local the call site names was last given
// before it (const s=...; let s=...; ,s=...), or "".
func (r *resolver) local(name string) string {
	before := r.src[max(0, r.at-maxLocalLookBack):r.at]
	decl, ok := r.decls[name]
	if !ok {
		decl = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|[,;{(]\s*)` + regexp.QuoteMeta(name) + `\s*=[^=>]`)
		r.decls[name] = decl
	}
	ms := decl.FindAllStringIndex(before, -1)
	if ms == nil {
		return ""
	}
	at := ms[len(ms)-1][1] - 1
	e := strings.TrimSpace(before[at : at+exprEnd(before[at:], 0)])
	if len(e) > maxExprSize {
		return ""
	}
	return e
}
