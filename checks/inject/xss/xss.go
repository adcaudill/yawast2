// Package xss detects reflected cross-site scripting.
package xss

import (
	"bytes"
	"context"
	"regexp"
	"strings"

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
		Intrusiveness: engine.Safe,
		Tags:          []string{"injection", "xss"},
		Rules:         []string{rule, ruleCSS, ruleLink, ruleFormAction, ruleFormActionCred},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range facts.InjectionPoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		if f := testPoint(ctx, env, p); f != nil {
			env.Emit(*f)
		}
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

func testPoint(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	canary := inject.Token(10)
	seen := map[string]bool{}
	var refs []reflection
	add := func(rs []reflection) {
		for _, r := range rs {
			k := r.kind + "|" + r.tag + "|" + r.attr + "|" + r.quote
			if !seen[k] {
				seen[k], seen[r.kind] = true, true
				refs = append(refs, r)
			}
		}
	}
	if ex, err := send(ctx, env, p, canary); err == nil && isHTML(ex) && bytes.Contains(ex.Body, []byte(canary)) {
		add(findReflections(ex.Body, canary))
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
	for _, r := range refs {
		if f := confirm(ctx, env, p, r); f != nil {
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
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			name, hasAttr := z.TagName()
			tag := string(name)
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key, val := string(k), string(v)
				switch {
				case strings.Contains(key, canary):
					out = append(out, reflection{kind: ctxHTML, tag: tag})
				case strings.Contains(val, canary):
					r := reflection{kind: ctxAttr, tag: tag, attr: key, quote: attrQuote(raw, key)}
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
				out = append(out, reflection{kind: ctxRaw, tag: rawTag, pre: line})
			} else {
				out = append(out, reflection{kind: ctxHTML})
			}
		case html.CommentToken:
			if bytes.Contains(z.Raw(), []byte(canary)) {
				out = append(out, reflection{kind: ctxComment})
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

// confirm sends the payload for r's context and verifies its effect.
func confirm(ctx context.Context, env *engine.Env, p inject.Point, r reflection) *finding.Finding {
	marker := inject.Token(10)
	tag := "yw" + inject.Letters(8)

	var attempts []attempt
	element := func(payload string) attempt {
		return attempt{payload, func(ex *httpx.Exchange) (string, bool) { return hasElement(ex.Body, tag) }, finding.ConfidenceCertain}
	}

	switch r.kind {
	case ctxHTML:
		attempts = append(attempts, element(marker+"<"+tag+">"))
	case ctxComment:
		attempts = append(attempts, element(marker+"--><"+tag+">"))
	case ctxRaw:
		attempts = append(attempts, element(marker+"</"+r.tag+"><"+tag+">"))
		if r.tag == "script" {
			attempts = append(attempts, scriptAttempts(r, marker)...)
		}
	case ctxAttr, ctxURLAttr:
		name := "yw" + inject.Letters(8)
		attempts = append(attempts, attempt{
			marker + r.quote + " " + name + "=" + r.quote + "1",
			func(ex *httpx.Exchange) (string, bool) { return hasAttribute(ex.Body, name) },
			finding.ConfidenceCertain,
		})
		if r.quote != "" {
			// Breaking out of the tag entirely also works when only the
			// quote and angle brackets survive.
			attempts = append(attempts, element(marker+r.quote+"><"+tag+">"))
		}
		if r.kind == ctxURLAttr && scriptURLAttrs[r.tag+" "+r.attr] {
			attempts = append(attempts, attempt{
				"javascript:" + marker,
				func(ex *httpx.Exchange) (string, bool) { return attrValuePrefix(ex.Body, r.attr, "javascript:"+marker) },
				finding.ConfidenceFirm,
			})
		}
		if strings.HasPrefix(strings.ToLower(r.attr), "on") {
			// Reflection into an event handler executes as script if quotes
			// within it are not escaped.
			attempts = append(attempts, scriptAttempts(reflection{kind: ctxRaw, tag: "script", pre: ""}, marker)...)
		}
	}

	for _, a := range attempts {
		ex, err := send(ctx, env, p, a.payload)
		if err != nil || !isHTML(ex) {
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

// attempt is one confirmation payload and how to verify its effect.
type attempt struct {
	payload string
	verify  func(*httpx.Exchange) (string, bool)
	conf    finding.Confidence
}

// scriptAttempts covers reflections inside JavaScript: breaking out of a
// string literal, or direct injection into code.
func scriptAttempts(r reflection, marker string) []attempt {
	quote := openQuote(r.pre)
	probe := marker + quote + ";" + marker + "//"
	want := marker + quote + ";" + marker
	return []attempt{{
		probe,
		func(ex *httpx.Exchange) (string, bool) {
			body := string(ex.Body)
			i := strings.Index(body, want)
			// The quote must not have been escaped with a backslash.
			if i < 0 || (quote != "" && strings.Contains(body, marker+`\`+quote)) {
				return "", false
			}
			return want, true
		},
		finding.ConfidenceFirm,
	}}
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
