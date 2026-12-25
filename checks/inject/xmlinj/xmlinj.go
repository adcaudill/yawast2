// Package xmlinj detects injection into the XML a server builds and
// processes: XInclude, XSLT, XML (markup), and XPath injection.
package xmlinj

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	ruleXInclude = "inject.xinclude"
	ruleXSLT     = "inject.xslt"
	ruleXML      = "inject.xml"
	ruleXPath    = "inject.xpath"
)

// Check tests each injection point for input that reaches XML the server
// builds by concatenation, most severe first, reporting the first found.
// Validated against lxml, PHP (libxml2, libxslt), and the JDK (Xerces,
// Xalan XSLTC) in test/labs/xml:
//
//   - XInclude: an xi:include element reading a system file as text; the
//     file in the response.
//   - XSLT: an xsl:value-of multiplying two random numbers (appended to a
//     value in a stylesheet, or a whole stylesheet as the value); the
//     product, twice.
//   - XML injection: a character reference and a CDATA section, which only
//     an XML parser turns into plain text; or, failing that, a closing tag
//     that makes the parser fail where a well-formed element doesn't.
//   - XPath injection: a quote that makes an XPath error where a valid
//     continuation doesn't; or count(/*)=1, true for any XML document, and
//     count(/*)=n, false, which only XPath evaluates (SQL has no count(/*)).
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.xml",
		Name: "XML, XPath, XSLT, and XInclude injection",
		Description: "Sends XInclude elements, XSLT instructions, XML markup, and XPath conditions in parameters, " +
			"and looks for an included file, a computed product, decoded markup, XML and XPath errors, and XPath conditions " +
			"that change the response.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "xml"},
		Rules:         []string{ruleXInclude, ruleXSLT, ruleXML, ruleXPath},
	}
}

type file struct {
	os, uri, name string
	re            *regexp.Regexp
}

var files = []file{
	{"unix", "file:///etc/passwd", "/etc/passwd", regexp.MustCompile(`root:[^:\n]*:0:0:`)},
	{"windows", "file:///c:/windows/win.ini", `C:\Windows\win.ini`, inject.WinINI},
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	var targets []file
	profile := stack.Of(env)
	for _, f := range files {
		if ex, _ := profile.Excludes(stack.OS, f.os); !ex {
			targets = append(targets, f)
		}
	}
	short := facts.Shorten(env)
	defer short.Note()
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Location == inject.LocPath || !env.AllowsPoint(p) {
			continue
		}
		t := &tester{env: env, p: p, files: targets, short: short.Is(ctx, p)}
		if f := t.run(ctx); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

type tester struct {
	env   *engine.Env
	p     inject.Point
	files []file
	short bool // the address refuses every value: conditions can't show
}

// send sends payload appended to the value, or as markup in an XML body's
// element (which is otherwise escaped), or replacing the value.
func (t *tester) send(ctx context.Context, payload string, mode inject.Mode, markup bool) (*httpx.Exchange, error) {
	var req *http.Request
	var err error
	if markup && t.p.Location == inject.LocXML {
		v := payload
		if mode == inject.Append {
			v = t.p.Value + payload
		}
		req, err = t.p.RawXML(ctx, v)
	} else {
		req, err = t.p.Build(ctx, payload, mode)
	}
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

func (t *tester) finding(rule, technique, payload string, conf finding.Confidence, ex *httpx.Exchange, highlight string, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	if data == nil {
		data = map[string]string{}
	}
	data["technique"] = technique
	ev.Data = data
	return &finding.Finding{
		RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name, ParameterIn: string(t.p.Location)},
		Evidence: ev,
	}
}

// text is a body as messages read: entities decoded.
func text(ex *httpx.Exchange) string { return html.UnescapeString(string(ex.Body)) }

func (t *tester) run(ctx context.Context) *finding.Finding {
	base, err := t.send(ctx, "", inject.Append, false)
	if err != nil {
		return nil
	}
	steps := []func(context.Context, *httpx.Exchange) *finding.Finding{t.xinclude, t.xslt, t.xmlMarkup, t.xpathError, t.xpathBoolean, t.xmlError}
	// XInclude, XSLT, and markup need "<" to reach the parser: where the
	// input loses it (the shared probe, every reflection without it), only
	// XPath and XML errors are left to try. An XML body's markup is its
	// structure, not its input.
	if t.p.Location != inject.LocXML && facts.Survival(ctx, t.env, t.p).InputRemoved('<') {
		steps = []func(context.Context, *httpx.Exchange) *finding.Finding{t.xpathError, t.xpathBoolean, t.xmlError}
	}
	for _, step := range steps {
		if f := step(ctx, base); f != nil {
			return f
		}
	}
	return nil
}

// xinclude appends an xi:include of a system file, as text.
func (t *tester) xinclude(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	for _, f := range t.files {
		if f.re.Match(base.Body) {
			continue
		}
		payload := `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" parse="text" href="` + f.uri + `"/>`
		ex, err := t.send(ctx, payload, inject.Append, true)
		if err != nil {
			continue
		}
		if m := f.re.Find(ex.Body); m != nil {
			return t.finding(ruleXInclude, "file included", payload, finding.ConfidenceCertain, ex, string(m),
				map[string]string{"file": f.name})
		}
	}
	return nil
}

// xslVendor recognizes the processors' answers to system-property('xsl:vendor').
var xslVendor = regexp.MustCompile(`libxslt|Apache Software Foundation(?: \(Xalan XSLTC\))?|SAXON[^<\n]{0,40}|Microsoft|Transformiix`)

const stylesheet = `<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/">%s</xsl:template></xsl:stylesheet>`

// xslt appends an instruction computing a product to a value in a
// stylesheet, then sends a whole stylesheet computing it as the value.
func (t *tester) xslt(ctx context.Context, _ *httpx.Exchange) *finding.Finding {
	forms := []struct {
		name string
		wrap func(string) string
		mode inject.Mode
	}{
		{"instruction", func(s string) string { return s }, inject.Append},
		{"stylesheet", func(s string) string { return strings.Replace(stylesheet, "%s", s, 1) }, inject.Replace},
	}
	for _, f := range forms {
		try := func() (*httpx.Exchange, string, string, bool) {
			a, b := inject.Number(1000, 9999), inject.Number(1000, 9999)
			payload := f.wrap(`<xsl:value-of select="` + strconv.Itoa(a) + "*" + strconv.Itoa(b) + `"/>`)
			ex, err := t.send(ctx, payload, f.mode, true)
			if err != nil {
				return nil, "", "", false
			}
			product := strconv.Itoa(a * b)
			return ex, payload, product, strings.Contains(string(ex.Body), product)
		}
		ex, payload, product, ok := try()
		if !ok {
			continue
		}
		if _, _, _, again := try(); !again {
			continue
		}
		data := map[string]string{"form": f.name}
		if v, err := t.send(ctx, f.wrap(`<xsl:value-of select="system-property('xsl:vendor')"/>`), f.mode, true); err == nil {
			if m := xslVendor.Find(v.Body); m != nil {
				data["vendor"] = string(m)
			}
		}
		return t.finding(ruleXSLT, "evaluation", payload, finding.ConfidenceCertain, ex, product, data)
	}
	return nil
}

// xmlMarkup appends a character reference and a CDATA section: both come
// back as plain text only if an XML parser read the value as markup.
func (t *tester) xmlMarkup(ctx context.Context, _ *httpx.Exchange) *finding.Finding {
	if t.p.Location == inject.LocXML {
		return nil // an XML body is markup: parsing it is what it's for
	}
	r1, r2 := strings.ToLower(inject.Letters(8)), strings.ToLower(inject.Letters(8))
	ref := "&#121;&#119;" + r1 // yw...
	ex, err := t.send(ctx, ref, inject.Append, true)
	if err != nil || !strings.Contains(string(ex.Body), "yw"+r1) {
		return nil
	}
	cdata := "<![CDATA[yw]]>" + r2
	ex2, err := t.send(ctx, cdata, inject.Append, true)
	if err != nil || !strings.Contains(string(ex2.Body), "yw"+r2) || strings.Contains(string(ex2.Body), "CDATA[yw") {
		return nil
	}
	return t.finding(ruleXML, "markup parsed", ref+"  /  "+cdata, finding.ConfidenceCertain, ex, "yw"+r1,
		map[string]string{"how": "a character reference and a CDATA section came back as plain text: an XML parser read the value as markup"})
}

// xmlErrors match XML parsers' errors for a document a closing tag broke.
var xmlErrors = regexp.MustCompile(`Opening and ending tag mismatch|must be terminated by the matching end-tag|SAXParseException|` +
	`XMLSyntaxError|System\.Xml\.XmlException|DOMDocument::loadXML\(\)|simplexml_load_string\(\)|XML parsing error|` +
	`(?:unexpected|mismatched) end tag|EndTag: '</' not found|The '\w+' start tag on line \d+ position \d+ does not match the end tag|` +
	`Extra content at the end of the document|markup in the document following the root element must be well-formed|` +
	`junk after document element|Data at the root level is invalid`)

// xmlError appends a closing tag, which breaks the document, where a
// comment doesn't.
func (t *tester) xmlError(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	if t.p.Location == inject.LocXML || xmlErrors.MatchString(text(base)) {
		return nil
	}
	tag := "yw" + strings.ToLower(inject.Letters(6))
	ex, err := t.send(ctx, "</"+tag+">", inject.Append, true)
	if err != nil {
		return nil
	}
	m := xmlErrors.FindString(text(ex))
	if m == "" {
		return nil
	}
	// The control: a comment, well-formed both inside an element and after
	// a whole document (a value that is the document).
	ok, err := t.send(ctx, "<!--"+tag+"-->", inject.Append, true)
	if err != nil || xmlErrors.MatchString(text(ok)) {
		return nil
	}
	return t.finding(ruleXML, "parse error", "</"+tag+">", finding.ConfidenceCertain, ex, m, map[string]string{"error": m})
}

// xpathErrors match XPath engines' errors for a broken expression.
var xpathErrors = regexp.MustCompile(`XPathEvalError|XPathExpressionException|XPathException|DOMXPath::(?:query|evaluate)\(\)|` +
	`SimpleXMLElement::xpath\(\)|misquoted literal|Invalid predicate|XPath error|has an invalid token|` +
	`Expected token '?\]'?|Unterminated string literal|XPST0003`)

// xpathContinuations close a quoted (or numeric) value and continue the
// predicate; {c} is the condition.
var xpathContinuations = []struct{ name, broken, tmpl string }{
	{"single-quoted", "'", "' and {c} and 'a'='a"},
	{"double-quoted", `"`, `" and {c} and "a"="a`},
	{"numeric", "", " and {c}"},
}

// xpathError breaks the predicate with a quote; continuing it validly
// (with count(/*)=1, true for any document) doesn't.
func (t *tester) xpathError(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	if xpathErrors.MatchString(text(base)) {
		return nil
	}
	for _, c := range xpathContinuations {
		if c.broken == "" {
			continue
		}
		ex, err := t.send(ctx, c.broken, inject.Append, false)
		if err != nil {
			continue
		}
		m := xpathErrors.FindString(text(ex))
		if m == "" {
			continue
		}
		ok, err := t.send(ctx, strings.ReplaceAll(c.tmpl, "{c}", "count(/*)=1"), inject.Append, false)
		if err != nil || xpathErrors.MatchString(text(ok)) {
			continue
		}
		return t.finding(ruleXPath, "error", c.broken, finding.ConfidenceCertain, ex, m, map[string]string{"error": m, "context": c.name})
	}
	return nil
}

// xpathBoolean appends count(/*)=1 (true for any XML document: one root)
// and count(/*)=n (false), as sums: the true condition behaves like the
// value, the false one doesn't, three times.
func (t *tester) xpathBoolean(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	if t.p.Value == "" || t.short {
		return nil
	}
	b2, err := t.send(ctx, "", inject.Append, false)
	if err != nil {
		return nil
	}
	cmp := inject.NewComparer(base, b2)
	if !cmp.Same(base, b2) {
		return nil
	}
	for _, c := range xpathContinuations {
		ok := true
		var tp, fp string
		var falseEx *httpx.Exchange
		var falses []*httpx.Exchange
		var payloads []string
		// Three times; four times when the false condition is a server error
		// (which a server also gives now and then under load), each round
		// with the original value answered as before.
		for round := 0; round < 4 && ok; round++ {
			if round == 3 && falseEx.Response.StatusCode < 500 {
				break
			}
			if round >= 1 {
				if b, err := t.send(ctx, "", inject.Append, false); err != nil || !cmp.Same(b, base) {
					ok = false
					break
				}
			}
			// In other numbers each round: a page that shows something made
			// of the value (Kimai colors a team by its name's hash, from a
			// few) matches the original now and then, and the same text
			// matched every time.
			n := inject.Number(10+20*round, 29+20*round)
			// (Minus, not plus, which becomes a space in a header or a cookie
			// the application URL-decodes.)
			tp = strings.ReplaceAll(c.tmpl, "{c}", fmt.Sprintf("%d-count(/*)=%d", n, n-1))
			// As long as the true one: a field that takes so many characters
			// refused only the longer (Kimai's postcode, 20).
			fp = strings.ReplaceAll(c.tmpl, "{c}", fmt.Sprintf("%d-count(/*)=%d", n, n-inject.Number(2, 9)))
			// Odd rounds false first: a page whose answer alternates with
			// the requests answers by turn, not by condition.
			var te, fe *httpx.Exchange
			var err1, err2 error
			if round%2 == 0 {
				te, err1 = t.send(ctx, tp, inject.Append, false)
				fe, err2 = t.send(ctx, fp, inject.Append, false)
			} else {
				fe, err2 = t.send(ctx, fp, inject.Append, false)
				te, err1 = t.send(ctx, tp, inject.Append, false)
			}
			if err1 != nil || err2 != nil {
				return nil
			}
			strip := []string{t.p.Value + tp, t.p.Value + fp, tp, fp}
			if !cmp.Same(te, base, strip...) || cmp.Same(fe, base, strip...) {
				ok = false
				break
			}
			falseEx = fe
			falses = append(falses, fe)
			payloads = append(payloads, t.p.Value+fp, fp)
		}
		// The false conditions agree with each other: the difference is the
		// condition, not content that changes from one answer to the next.
		if ok && len(falses) >= 2 && !cmp.Same(falses[0], falses[1], payloads...) {
			ok = false
		}
		// The true condition with a function XPath doesn't have fails (an
		// error, or false); where the value is only text (a page's markdown,
		// saved and shown: BookStack), it answers like the true one.
		if ok {
			cp := strings.ReplaceAll(c.tmpl, "{c}", "yw"+strings.ToLower(inject.Letters(5))+"(/*)+10=11")
			if ce, err := t.send(ctx, cp, inject.Append, false); err != nil || cmp.Same(ce, base, t.p.Value+cp, cp, t.p.Value+tp, tp) {
				ok = false
			}
		}
		if ok {
			f := t.finding(ruleXPath, "condition", tp+"  /  "+fp, finding.ConfidenceFirm, falseEx, "",
				map[string]string{"context": c.name, "true_payload": tp, "false_payload": fp})
			f.Evidence.Diff = inject.DiffLines(base, falseEx, append(payloads, tp, fp)...)
			return f
		}
	}
	return nil
}
