package xss

import (
	"bytes"
	"context"
	"net/url"
	"strings"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Rules for what a reflection controls when it can't inject script: the
// page's CSS, a link, a form's action. Template engines that encode HTML
// stop cross-site scripting and none of these.
const (
	ruleCSS            = "inject.css.reflected"
	ruleLink           = "inject.link.reflected"
	ruleFormAction     = "inject.form-action.reflected"
	ruleFormActionCred = "inject.form-action.credentials"
)

// scriptURLAttrs are the URL attributes where a javascript: URL runs (on a
// click, a submit, or loading); elsewhere (img src, link href, base href)
// browsers don't run it.
var scriptURLAttrs = map[string]bool{
	"a href": true, "area href": true, "form action": true, "button formaction": true,
	"input formaction": true, "iframe src": true, "frame src": true, "object data": true,
}

// lesser confirms what a reflection controls short of script, or a script
// loaded from another host: the URL of a link, form, style sheet, script, or
// the document's base; or CSS declarations and rules.
func lesser(ctx context.Context, env *engine.Env, p inject.Point, r reflection) *finding.Finding {
	// What the probe showed rules some out: attributes decode character
	// references before CSS or a URL is read; a style element doesn't.
	attrOK := []inject.Treatment{inject.Raw, inject.Entity}
	if r.surv != nil {
		switch {
		case r.kind == ctxURLAttr && !r.surv.Allows("/:", attrOK...):
			return nil
		case r.kind == ctxAttr && r.attr == "style" && !r.surv.Allows(";:"+cssQuote(r.pre), attrOK...):
			return nil
		case r.kind == ctxRaw && r.tag == "style" && !r.surv.Allows("{};:"+cssQuote(r.pre)):
			return nil
		}
	}
	switch {
	case r.kind == ctxURLAttr:
		return urlControl(ctx, env, p, r)
	case r.kind == ctxAttr && r.attr == "style":
		return cssDeclaration(ctx, env, p, r)
	case r.kind == ctxRaw && r.tag == "style":
		return cssRule(ctx, env, p, r)
	}
	return nil
}

// urlControl sends URLs of another host (absolute, then scheme-relative, as
// apps that refuse javascript: often still allow both) and checks that the
// element's attribute points there.
func urlControl(ctx context.Context, env *engine.Env, p inject.Point, r reflection) *finding.Finding {
	key := r.tag + " " + r.attr
	switch key {
	case "a href", "area href", "iframe src", "frame src", "form action", "button formaction",
		"input formaction", "link href", "base href", "script src":
	default:
		return nil // an image or media source: little to gain
	}
	host := "yw" + inject.Letters(8) + ".example"
	marker := inject.Token(10)
	for _, payload := range []string{"https://" + host + "/" + marker, "//" + host + "/" + marker} {
		ex, err := send(ctx, env, p, payload)
		if err != nil || !isHTML(ex) {
			continue
		}
		el, ok := elementWith(ex.Body, r.tag, r.attr, func(v string) bool {
			u, err := url.Parse(strings.TrimSpace(v))
			return err == nil && strings.EqualFold(u.Hostname(), host) && strings.Contains(u.Path, marker)
		})
		if !ok {
			continue
		}
		rid, conf := ruleLink, finding.ConfidenceCertain
		data := map[string]string{"context": r.kind, "element": r.tag, "attribute": r.attr}
		switch {
		case r.tag == "script":
			rid, conf = rule, finding.ConfidenceFirm
			data["context"] = "script-src"
		case r.tag == "link" && hasToken(el.attrs["rel"], "stylesheet"):
			rid = ruleCSS
			data["context"] = "stylesheet-import"
		case r.tag == "link":
			continue // a preload, icon, canonical: no effect worth reporting
		case r.tag == "base":
			if s, ok := relativeScript(ex.Body); ok {
				rid, conf = rule, finding.ConfidenceFirm
				data["context"] = "base-href"
				data["relative_script"] = s
			} else {
				data["context"] = "base-href"
			}
		case r.attr == "action" || r.attr == "formaction":
			rid = ruleFormAction
			if el.password {
				rid = ruleFormActionCred
				data["password_field"] = "true"
			}
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = el.raw
		ev.Data = data
		return &finding.Finding{RuleID: rid, Confidence: conf, Location: location(p), Evidence: ev}
	}
	return nil
}

// cssDeclaration adds a custom property after the reflection in a style
// attribute: a semicolon that survives adds the attacker's declarations.
// The attribute's value is read decoded, as CSS sees it (&#39; is a quote).
func cssDeclaration(ctx context.Context, env *engine.Env, p inject.Point, r reflection) *finding.Finding {
	marker := inject.Token(10)
	prop := "--yw" + inject.Letters(8) + ":1"
	quote := cssQuote(r.pre)
	payload := marker + quote + ";" + prop
	want := marker + quote + ";" + prop
	ex, err := send(ctx, env, p, payload)
	if err != nil || !isHTML(ex) {
		return nil
	}
	el, ok := elementWith(ex.Body, r.tag, "style", func(v string) bool {
		return strings.Contains(v, want) && (quote == "" || !strings.Contains(v, marker+`\`+quote))
	})
	if !ok {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = el.raw
	ev.Data = map[string]string{"context": "style-attribute", "element": r.tag, "attribute": "style"}
	return &finding.Finding{RuleID: ruleCSS, Confidence: finding.ConfidenceFirm, Location: location(p), Evidence: ev}
}

// cssRule closes the block the reflection is in and adds a rule: braces
// that survive in a style element add the attacker's rules (attribute
// selectors that read the page, backgrounds that call out).
func cssRule(ctx context.Context, env *engine.Env, p inject.Point, r reflection) *finding.Finding {
	marker := inject.Token(10)
	sel := "#yw" + inject.Letters(8)
	quote := cssQuote(r.pre)
	payload := marker + quote + ";}" + sel + "{color:red}"
	ex, err := send(ctx, env, p, payload)
	if err != nil || !isHTML(ex) {
		return nil
	}
	text, ok := styleText(ex.Body, marker)
	if !ok || !strings.Contains(text, payload) || (quote != "" && strings.Contains(text, marker+`\`+quote)) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = payload
	ev.Data = map[string]string{"context": "style-element", "element": "style"}
	return &finding.Finding{RuleID: ruleCSS, Confidence: finding.ConfidenceFirm, Location: location(p), Evidence: ev}
}

// cssQuote is the CSS string delimiter open at the end of pre ("" if none).
func cssQuote(pre string) string {
	if q := openQuote(pre); q != "`" {
		return q
	}
	return ""
}

func location(p inject.Point) finding.Location {
	return finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)}
}

// element is an element found in a response.
type element struct {
	raw      string
	attrs    map[string]string
	password bool // a form with a password field (for forms, and buttons in one)
}

// elementWith finds the first tag element whose attr value satisfies ok.
// For a form, or a button or input inside one, it records whether the form
// has a password field.
func elementWith(body []byte, tag, attr string, ok func(string) bool) (element, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	var found *element
	inForm, formHasPassword := false, false
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if found != nil {
				return *found, true
			}
			return element{}, false
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "form" {
				if found != nil && (tag == "form" || inForm) {
					found.password = formHasPassword
					return *found, true
				}
				inForm, formHasPassword = false, false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			name, more := z.TagName()
			attrs := map[string]string{}
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			n := string(name)
			if n == "form" {
				inForm, formHasPassword = true, false
			}
			if n == "input" && strings.EqualFold(attrs["type"], "password") {
				formHasPassword = true
			}
			if found == nil && n == tag {
				if v, has := attrs[attr]; has && ok(v) {
					found = &element{raw: raw, attrs: attrs}
					// A form, or its submit button: read on to the form's end
					// for a password field.
					submitter := inForm && (n == "button" || n == "input")
					if n != "form" && !submitter {
						return *found, true
					}
				}
			}
		}
	}
}

// styleText returns the text of the style element containing marker.
func styleText(body []byte, marker string) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	in := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken:
			name, _ := z.TagName()
			in = string(name) == "style"
		case html.EndTagToken:
			in = false
		case html.TextToken:
			if t := string(z.Text()); in && strings.Contains(t, marker) {
				return t, true
			}
		}
	}
}

// relativeScript returns the src of a script loaded by a URL that a <base>
// element moves (any without a scheme or a host: js/app.js, /js/app.js),
// if the page has one.
func relativeScript(body []byte) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			if string(name) != "script" {
				continue
			}
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				if string(k) != "src" {
					continue
				}
				s := strings.TrimSpace(string(v))
				if u, err := url.Parse(s); err == nil && s != "" && u.Scheme == "" && !strings.HasPrefix(s, "//") {
					return s, true
				}
			}
		}
	}
}

func hasToken(list, tok string) bool {
	for _, f := range strings.Fields(strings.ToLower(list)) {
		if f == tok {
			return true
		}
	}
	return false
}
