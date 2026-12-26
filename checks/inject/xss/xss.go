// Package xss detects reflected cross-site scripting.
package xss

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.xss.reflected"

// Check finds parameters reflected into HTML, works out the context of each
// reflection, and confirms injection with a context-specific payload.
// Confirmation is structural where possible: the response is parsed and
// must contain the element or attribute the payload introduces.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.xss",
		Name: "Reflected cross-site scripting",
		Description: "Reflects a marker through each parameter, determines the HTML context, and " +
			"confirms that context-appropriate markup is reflected without encoding; where script can't " +
			"be injected, confirms control of CSS, a link, a form's action, or the base URL.",
		Phase:         engine.PhaseActive,
		Priority:      2,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "xss"},
		Rules:         []string{rule, ruleCSS, ruleLink, ruleFormAction, ruleFormActionCred},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	var skipped atomic.Int64
	// A header that every page's layout writes (Dolibarr's stylesheet link,
	// from Accept-Language) is one flaw: a finding for the first page, with
	// the others that write it in the same place.
	type headerXSS struct {
		p inject.Point
		f *finding.Finding
	}
	var mu sync.Mutex // guards headers
	var headers []headerXSS
	place := func(f *finding.Finding) string {
		d := f.Evidence.Data
		return strings.Join([]string{f.RuleID, f.Location.Parameter, d["context"], d["element"], d["attribute"]}, "|")
	}
	defer func() {
		// In the points' order, whichever was tested first.
		order := map[string]int{}
		for i, p := range facts.InjectionPoints(env) {
			order[p.Key()] = i
		}
		slices.SortStableFunc(headers, func(a, b headerXSS) int { return order[a.p.Key()] - order[b.p.Key()] })
		var first []*finding.Finding
		alsoOn := map[string][]string{}
		for _, h := range headers {
			if at := place(h.f); slices.ContainsFunc(first, func(f *finding.Finding) bool { return place(f) == at }) {
				alsoOn[at] = append(alsoOn[at], h.f.Location.URL)
			} else {
				first = append(first, h.f)
			}
		}
		for _, f := range first {
			if o := alsoOn[place(f)]; len(o) > 0 {
				f.Evidence.Data["also_on"] = strings.Join(o, "\n")
			}
			env.Emit(*f)
		}
	}()
	if err := facts.TestPoints(ctx, env, func(ctx context.Context, p inject.Point) {
		if !env.AllowsPoint(p) {
			return
		}
		f := testPoint(ctx, env, p, &skipped)
		switch {
		case f == nil:
		case p.Location != inject.LocHeader || f.Evidence.Data == nil:
			env.Emit(*f)
		default:
			mu.Lock()
			headers = append(headers, headerXSS{p, f})
			mu.Unlock()
		}
	}); err != nil {
		return err
	}
	for _, p := range pathInfoPoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		if f := testPoint(ctx, env, p, &skipped); f != nil {
			env.Emit(*f)
		}
	}
	if n := skipped.Load(); n > 0 {
		env.Note(strconv.FormatInt(n, 10) + " payloads weren't sent: the character probe showed the parameter's " +
			"filtering would stop them (a quote or angle bracket encoded, escaped, or removed where they'd land)")
	}
	return nil
}

// Context kinds.
const (
	ctxHTML    = "html"
	ctxAttr    = "attribute"
	ctxURLAttr = "url-attribute"
	ctxRaw     = "raw-text" // script, style, textarea, title
	ctxComment = "comment"
)

type reflection struct {
	kind  string
	tag   string // enclosing element for raw text; element for attributes
	attr  string
	quote string // attribute quote character, "" if unquoted
	pre   string // script text before the marker on the same line; an attribute's value before it
	// offset is where the marker is in the body; surv, what the probe
	// showed of each character there (nil: nothing is known).
	offset int
	surv   inject.Survival
}

func send(ctx context.Context, env *engine.Env, p inject.Point, value string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, value, inject.Replace)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

func isHTML(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}

func testPoint(ctx context.Context, env *engine.Env, p inject.Point, skipped *atomic.Int64) *finding.Finding {
	// The character-survival probe: where the value lands, and what each
	// character becomes there, from one request.
	pr := facts.Survival(ctx, env, p)
	if pr.Reflected() {
		// A form given new codes may have shown the probe only because its
		// code happened to be taken: the payloads, with others, are saved,
		// and shown nowhere (Dolibarr's new company).
		if f := testProbed(ctx, env, p, pr, skipped); f != nil || len(p.Generated) == 0 || ctx.Err() != nil {
			return f
		}
	}
	if q, again := facts.SurvivalRefused(ctx, env, p); again != nil {
		return testProbed(ctx, env, q, again, skipped)
	}
	if pr.Reflected() {
		return nil
	}
	return testProbed(ctx, env, p, pr, skipped)
}

// testProbed tests p, whose character-survival probe came back as pr says.
func testProbed(ctx context.Context, env *engine.Env, p inject.Point, pr *facts.Probed, skipped *atomic.Int64) *finding.Finding {
	seen := map[string]bool{}
	var refs []reflection
	add := func(rs []reflection) {
		for _, r := range rs {
			// Two links alike, one with the value encoded and one without
			// (Dolibarr's print link beside its tab), are two places.
			k := r.kind + "|" + r.tag + "|" + r.attr + "|" + r.quote + "|" + r.surv.Summary()
			if !seen[k] {
				seen[k], seen[r.kind] = true, true
				refs = append(refs, r)
			}
		}
	}
	// JSON whose fields the page writes as HTML (see jsonhtml.go): the
	// fields that hold the value, read as a page.
	var jsonFields []string
	reflected := pr.Reflected() && pr.Exchange != nil
	switch {
	case reflected && isJSON(pr.Exchange):
		if page, names := asHTML(pr.Exchange, pr.Probe.Canary); page != nil {
			jsonFields = names
			rs := findReflections(page.Body, pr.Probe.Canary)
			for i := range rs {
				rs[i].surv = pr.Probe.Read(page.Body, rs[i].offset)
			}
			add(rs)
		}
	case reflected && isHTML(pr.Exchange):
		rs := findReflections(pr.Exchange.Body, pr.Probe.Canary)
		for i := range rs {
			rs[i].surv = pr.At[rs[i].offset]
		}
		add(rs)
		// Only in links, percent-encoded: a filter that empties a value
		// with a double quote in it (Dolibarr's) may have kept it out of
		// the page's text. The one character that needs no quote.
		if !slices.ContainsFunc(rs, func(r reflection) bool { return r.surv['<'] != inject.URLEncoded }) {
			bare := inject.Token(10)
			if ex, err := send(ctx, env, p, bare+"<"+inject.Token(4)); err == nil && isHTML(ex) && bytes.Contains(ex.Body, []byte(bare+"<")) {
				add(slices.DeleteFunc(findReflections(ex.Body, bare), func(r reflection) bool {
					return !bytes.HasPrefix(ex.Body[min(len(ex.Body), r.offset):], []byte(bare+"<"))
				}))
			}
		}
	default:
		// Not reflected as sent (refused, or cut at the first special
		// character): a plain marker, with nothing known of the filtering.
		canary := inject.Token(10)
		if ex, err := send(ctx, env, p, canary+"z"); err == nil && isHTML(ex) && bytes.Contains(ex.Body, []byte(canary)) {
			add(findReflections(ex.Body, canary))
		}
	}
	// A parameter that holds a URL or path is often checked for being one
	// (javascript: refused): the canary as a path finds where it lands.
	if looksLikeURL(p.Value) && !seen[ctxURLAttr] {
		path := "/" + inject.Token(10)
		if ex, err := send(ctx, env, p, path); err == nil && isHTML(ex) && bytes.Contains(ex.Body, []byte(path)) {
			for _, r := range findReflections(ex.Body, path) {
				if r.kind == ctxURLAttr {
					add([]reflection{r})
				}
			}
		}
	}
	if len(refs) == 0 {
		return nil
	}
	var raw *httpx.Exchange // the JSON answer, for the evidence
	sendReflected := sender{do: func(payload string) (*httpx.Exchange, error) {
		ex, err := send(ctx, env, p, payload)
		if err != nil || len(jsonFields) == 0 {
			return ex, err
		}
		raw = ex
		if page := fieldsAt(ex, jsonFields); page != nil {
			return page, nil
		}
		return ex, nil
	}}
	for _, r := range refs {
		if f := confirm(p, r, skipped, sendReflected); f != nil {
			if len(jsonFields) > 0 && raw != nil {
				ev := raw.Evidence()
				f.Evidence.Request, f.Evidence.Response = ev.Request, ev.Response
				f.Evidence.Data["json_field"] = strings.Join(jsonFields, ", ")
				f.Evidence.Data["shown"] = "the JSON answer's " + strings.Join(jsonFields, ", ") +
					" is HTML the server built (with markup of its own), which the page writes as HTML; the value is in it, unescaped"
			}
			return f
		}
	}
	// No script: what the reflections control short of it.
	for _, r := range refs {
		if f := lesser(ctx, env, p, r); f != nil {
			return f
		}
	}
	return nil
}

var rawTextTags = map[string]bool{"script": true, "style": true, "textarea": true, "title": true, "xmp": true, "noscript": false}

var urlAttrs = map[string]bool{"href": true, "src": true, "action": true, "formaction": true, "data": true, "xlink:href": true}

// looksLikeURL reports whether a parameter's value is a URL or a path.
func looksLikeURL(v string) bool {
	l := strings.ToLower(v)
	return strings.HasPrefix(v, "/") || strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// findReflections tokenizes body and reports the context of each occurrence
// of canary (a URL attribute whose value starts with it is one the
// parameter controls from the start).
func findReflections(body []byte, canary string) []reflection {
	var out []reflection
	z := html.NewTokenizer(bytes.NewReader(body))
	rawTag := ""
	// The tokens' raw bytes are the body, in order: off is where the
	// current token starts.
	off, next := 0, 0
	for {
		tt := z.Next()
		off = next
		next += len(z.Raw())
		switch tt {
		case html.ErrorToken:
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			from := 0 // the next occurrence of canary in the tag to place
			at := func() int {
				i := strings.Index(raw[from:], canary)
				if i < 0 {
					return -1
				}
				from += i + len(canary)
				return off + from - len(canary)
			}
			name, hasAttr := z.TagName()
			tag := string(name)
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key, val := string(k), string(v)
				switch {
				case strings.Contains(key, canary):
					out = append(out, reflection{kind: ctxHTML, tag: tag, offset: at()})
				case strings.Contains(val, canary):
					r := reflection{kind: ctxAttr, tag: tag, attr: key, quote: attrQuote(raw, key), offset: at()}
					r.pre, _, _ = strings.Cut(val, canary)
					if urlAttrs[key] && strings.HasPrefix(val, canary) {
						r.kind = ctxURLAttr
					}
					out = append(out, r)
				}
			}
			if tt == html.StartTagToken && rawTextTags[tag] {
				rawTag = tag
			}
		case html.EndTagToken:
			rawTag = ""
		case html.TextToken:
			text := string(z.Raw())
			i := strings.Index(text, canary)
			if i < 0 {
				continue
			}
			if rawTag != "" {
				line := text[:i]
				if j := strings.LastIndexByte(line, '\n'); j >= 0 {
					line = line[j+1:]
				}
				out = append(out, reflection{kind: ctxRaw, tag: rawTag, pre: line, offset: off + i})
			} else {
				out = append(out, reflection{kind: ctxHTML, offset: off + i})
			}
		case html.CommentToken:
			if i := bytes.Index(z.Raw(), []byte(canary)); i >= 0 {
				out = append(out, reflection{kind: ctxComment, offset: off + i})
			}
		}
	}
}

func attrQuote(raw, key string) string {
	re := regexp.MustCompile(`(?is)[\s/]` + regexp.QuoteMeta(key) + `\s*=\s*(["']?)`)
	if m := re.FindStringSubmatch(raw); m != nil {
		return m[1]
	}
	return ""
}

// sender sends a payload and returns the page to verify it in: the
// response (reflected), or a page fetched after submitting it (stored).
// stored says the payload stays on the site, seen by its visitors: only
// payloads that leave the page working are sent.
type sender struct {
	do     func(payload string) (*httpx.Exchange, error)
	stored bool
	// formatted says the page keeps harmless elements of the value's by
	// design (runsScript): one of ours on it proves nothing.
	formatted bool
}

// confirm sends the payloads for r's context that its filtering lets
// through, and verifies their effect.
func confirm(p inject.Point, r reflection, skipped *atomic.Int64, s sender) *finding.Finding {
	marker := inject.Token(10)
	tag := "yw" + inject.Letters(8)

	var attempts []attempt
	// A letter more at the end, for an application that drops or replaces
	// the value's last character.
	element := func(payload, needs string) attempt {
		payload += "z"
		return attempt{payload: payload, verify: func(ex *httpx.Exchange) (string, bool) { return hasElement(ex.Body, tag) },
			conf: finding.ConfidenceCertain, needs: needs, element: true}
	}

	switch r.kind {
	case ctxHTML:
		attempts = append(attempts, element(marker+"<"+tag+">", "<"))
	case ctxComment:
		attempts = append(attempts, element(marker+"--><"+tag+">", "<>"))
	case ctxRaw:
		// Stored, a script isn't ended early: the page's own script after
		// the value would break for every visitor.
		if !s.stored || r.tag != "script" {
			attempts = append(attempts, element(marker+"</"+r.tag+"><"+tag+">", "</>"))
		}
		if r.tag == "script" {
			attempts = append(attempts, scriptAttempts(r, marker, false, s.stored)...)
		}
	case ctxAttr, ctxURLAttr:
		name := "yw" + inject.Letters(8)
		sep := r.quote + " ="
		attempts = append(attempts, attempt{
			payload: marker + r.quote + " " + name + "=" + r.quote + "1",
			verify:  func(ex *httpx.Exchange) (string, bool) { return hasAttribute(ex.Body, name) },
			conf:    finding.ConfidenceCertain, needs: sep,
		})
		if r.quote != "" {
			// Breaking out of the tag entirely also works when only the
			// quote and angle brackets survive.
			attempts = append(attempts, element(marker+r.quote+"><"+tag+">", r.quote+"<>"))
		}
		if r.kind == ctxURLAttr && scriptURLAttrs[r.tag+" "+r.attr] {
			attempts = append(attempts, attempt{
				payload: "javascript:" + marker,
				verify:  func(ex *httpx.Exchange) (string, bool) { return attrValuePrefix(ex.Body, r.attr, "javascript:"+marker) },
				conf:    finding.ConfidenceFirm,
				// The browser decodes the attribute's character references
				// before it reads the URL.
				needs: ":", ok: []inject.Treatment{inject.Raw, inject.Entity},
			})
		}
		if strings.HasPrefix(strings.ToLower(r.attr), "on") {
			// An event handler is script: a string in it ends at its
			// quote, encoded or not (the browser decodes the attribute
			// before it runs the handler).
			attempts = append(attempts, scriptAttempts(r, marker, true, s.stored)...)
		}
	}

	for _, a := range attempts {
		if s.formatted && a.element {
			continue // it may be the page's text that has it, not this place
		}
		if r.surv != nil && !r.surv.Allows(a.needs, a.okOrRaw()...) {
			skipped.Add(1)
			continue
		}
		ex, err := s.do(a.payload)
		if err != nil || ex == nil || !isHTML(ex) {
			continue
		}
		highlight, ok := a.verify(ex)
		if !ok {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = a.payload
		ev.Highlight = highlight
		ev.Data = map[string]string{"context": r.kind}
		if r.tag != "" {
			ev.Data["element"] = r.tag
		}
		if r.attr != "" {
			ev.Data["attribute"] = r.attr
		}
		if r.surv != nil {
			ev.Data["characters"] = r.surv.Summary()
		}
		if a.technique != "" {
			ev.Data["technique"] = a.technique
		}
		return &finding.Finding{
			RuleID:     rule,
			Confidence: a.conf,
			Location: finding.Location{
				URL:         p.URL.String(),
				Method:      p.Method,
				Parameter:   p.Name,
				ParameterIn: string(p.Location),
			},
			Evidence: ev,
		}
	}
	return nil
}

// attempt is one confirmation payload, how to verify its effect, and the
// characters it needs (in the treatments ok, Raw if none).
type attempt struct {
	payload   string
	verify    func(*httpx.Exchange) (string, bool)
	conf      finding.Confidence
	needs     string
	ok        []inject.Treatment
	technique string
	element   bool // proved by an element of ours, anywhere on the page
}

func (a attempt) okOrRaw() []inject.Treatment {
	if len(a.ok) == 0 {
		return []inject.Treatment{inject.Raw}
	}
	return a.ok
}

// scriptAttempts cover reflections inside JavaScript: breaking out of a
// string literal, or direct injection into code; and, where the string's
// quote is backslash-escaped but a backslash isn't, sending a backslash
// first (the application's escape then escapes it, and the quote ends the
// string). inHandler says the script is an event handler attribute: its
// value is decoded before it runs, so encoded quotes work, and it's read
// from the attribute.
//
// stored: the payload stays in the page, so the string is joined with
// another ('+'), which runs as valid script, rather than ended with ';'
// and a comment; and the backslash form (which leaves an escaped quote
// behind) isn't sent.
func scriptAttempts(r reflection, marker string, inHandler, stored bool) []attempt {
	pre := r.pre
	quote := openQuote(pre)
	m2 := inject.Token(10)
	ok := []inject.Treatment{inject.Raw}
	if inHandler {
		ok = []inject.Treatment{inject.Raw, inject.Entity}
	}
	breakout := func(payload, want, technique string) attempt {
		return attempt{
			payload: payload,
			verify: func(ex *httpx.Exchange) (string, bool) {
				var code string
				if inHandler {
					v, found := attrValueContaining(ex.Body, r.attr, marker)
					if !found {
						return "", false
					}
					code = v
				} else {
					code = string(ex.Body)
				}
				i := strings.Index(code, want)
				// The quote must not have been escaped with a backslash
				// (an escaped backslash before it, \\, is the bypass).
				if i < 0 || (quote != "" && technique == "" && strings.Contains(code, marker+`\`+quote)) {
					return "", false
				}
				return want, true
			},
			conf: finding.ConfidenceFirm, needs: quote + ";", ok: ok, technique: technique,
		}
	}
	if stored {
		if quote == "" {
			return nil // code, not a string: anything sent would run as it is
		}
		a := breakout(marker+quote+"+"+quote+m2, marker+quote+"+"+quote+m2, "")
		a.needs = quote + "+"
		return []attempt{a}
	}
	out := []attempt{breakout(marker+quote+";"+m2+"//", marker+quote+";"+m2, "")}
	if quote != "" && r.surv != nil && r.surv['\\'] == inject.Raw && r.surv[quote[0]] == inject.Escaped {
		a := breakout(marker+`\`+quote+";"+m2+"//", marker+`\\`+quote+";"+m2, "backslash")
		a.needs, a.ok = "\\;", []inject.Treatment{inject.Raw}
		out = append(out, a)
	}
	return out
}

// openQuote returns the JavaScript string delimiter that is open at the end
// of pre, or "" if pre ends outside a string.
func openQuote(pre string) string {
	var open rune
	escaped := false
	for _, c := range pre {
		switch {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case open != 0 && c == open:
			open = 0
		case open == 0 && (c == '\'' || c == '"' || c == '`'):
			open = c
		}
	}
	if open == 0 {
		return ""
	}
	return string(open)
}

// hasElement reports whether body parses with an element named tag.
func hasElement(body []byte, tag string) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			if name, _ := z.TagName(); string(name) == tag {
				return string(z.Raw()), true
			}
		}
	}
}

// hasAttribute reports whether any element in body has attribute name.
func hasAttribute(body []byte, name string) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			_, more := z.TagName()
			for more {
				var k []byte
				k, _, more = z.TagAttr()
				if string(k) == name {
					return raw, true
				}
			}
		}
	}
}

// attrValuePrefix reports whether any attr attribute value starts with prefix.
func attrValuePrefix(body []byte, attr, prefix string) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			_, more := z.TagName()
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				if string(k) == attr && strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(v))), prefix) {
					return raw, true
				}
			}
		}
	}
}

// attrValueContaining returns the decoded value of the first attr
// attribute that holds marker.
func attrValueContaining(body []byte, attr, marker string) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			_, more := z.TagName()
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				if string(k) == attr && strings.Contains(string(v), marker) {
					return string(v), true
				}
			}
		}
	}
}

// scriptPage is a path ending in a script the server runs, which takes text
// after it as PATH_INFO.
var scriptPage = regexp.MustCompile(`(?i)\.(?:php\d?|phtml|cgi|pl|asp)$`)

// maxPathInfoPages bounds the scripts tried (one request each, where
// PATH_INFO isn't shown).
const maxPathInfoPages = 50

// pathInfoPoints are the site's scripts (PHP, CGI) with a segment added
// after them: PATH_INFO, which pages write back as their own address
// ($_SERVER['PHP_SELF'] in a form's action, a link to themselves),
// decoded by the web server (MantisBT's view_filters_page.php,
// CVE-2018-16514). Scripts whose page names their own path first (those
// that write their address), then the others, one a script.
func pathInfoPoints(env *engine.Env) []inject.Point {
	seen := map[string]bool{}
	var self, other []inject.Point
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		if st := ex.Response.StatusCode; st < 200 || st >= 300 || !scriptPage.MatchString(u.Path) ||
			!strings.EqualFold(u.Host, env.Target.Host) || seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		// The script alone: its page as the crawl saw it may be a variant
		// a query selects (a static view without its own links).
		pu := *u
		pu.Path, pu.RawPath, pu.RawQuery, pu.Fragment = u.Path+"/yw", u.EscapedPath()+"/yw", "", ""
		p := inject.Point{Method: http.MethodGet, URL: &pu, Location: inject.LocPath, Name: "PATH_INFO",
			Value: "yw", Segment: strings.Count(pu.EscapedPath(), "/"), Tail: true, Source: "path-info"}
		if bytes.Contains(ex.Body, []byte(u.EscapedPath()+"?")) || bytes.Contains(ex.Body, []byte(u.EscapedPath()+`"`)) {
			self = append(self, p)
		} else {
			other = append(other, p)
		}
	}
	self = append(self, other...)
	out := self
	if len(out) > maxPathInfoPages {
		out = out[:maxPathInfoPages]
	}
	return out
}
