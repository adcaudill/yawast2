// Package csp parses Content-Security-Policy headers and meta elements
// (CSP Level 3) and evaluates how well they protect against script
// injection: whether inline script, eval, or arbitrary hosts are allowed,
// whether allowlisted hosts offer known bypasses, and whether the policy is
// written as its author intended (syntax mistakes browsers silently accept).
package csp

import (
	"encoding/base64"
	"slices"
	"strings"
)

// Directive is one directive of a policy.
type Directive struct {
	Name    string   // lower case
	Sources []string // as written (keywords keep their quotes)
}

// Policy is one parsed policy.
type Policy struct {
	Raw        string
	Directives []Directive // in order, first occurrence of each name
	byName     map[string]*Directive
	// Problems are syntax mistakes: the policy does not mean what it says.
	Problems []string
	// Deprecated lists directives browsers no longer support.
	Deprecated []string
	Meta       bool // delivered in a <meta> element
	ReportOnly bool
}

// Get returns the named directive, or nil.
func (p *Policy) Get(name string) *Directive { return p.byName[name] }

// fetchDirectives take source lists.
var fetchDirectives = map[string]bool{
	"default-src": true, "script-src": true, "script-src-elem": true, "script-src-attr": true, "style-src": true,
	"style-src-elem": true, "style-src-attr": true, "img-src": true, "font-src": true, "connect-src": true,
	"media-src": true, "object-src": true, "frame-src": true, "child-src": true, "worker-src": true,
	"manifest-src": true, "fenced-frame-src": true,
	// Not fetch directives, but source lists all the same.
	"base-uri": true, "form-action": true, "frame-ancestors": true,
}

// otherDirectives are valid directives without source lists.
var otherDirectives = map[string]bool{
	"sandbox": true, "report-uri": true, "report-to": true, "upgrade-insecure-requests": true,
	"require-trusted-types-for": true, "trusted-types": true, "webrtc": true,
}

// deprecatedDirectives are no longer supported (or never shipped widely).
var deprecatedDirectives = map[string]string{
	"block-all-mixed-content": "superseded by upgrade-insecure-requests",
	"plugin-types":            "removed with plugins",
	"reflected-xss":           "never supported",
	"referrer":                "replaced by the Referrer-Policy header",
	"prefetch-src":            "removed from CSP Level 3",
	"navigate-to":             "removed from CSP Level 3",
	"require-sri-for":         "never supported by browsers",
	"disown-opener":           "never supported",
}

// keywords are the quoted source keywords.
var keywords = map[string]bool{
	"'self'": true, "'none'": true, "'unsafe-inline'": true, "'unsafe-eval'": true, "'strict-dynamic'": true,
	"'unsafe-hashes'": true, "'report-sample'": true, "'wasm-unsafe-eval'": true, "'unsafe-allow-redirects'": true,
	"'inline-speculation-rules'": true,
}

// metaIgnored are directives a <meta> policy cannot set.
var metaIgnored = []string{"frame-ancestors", "report-uri", "sandbox"}

// Parse parses one policy (a header value may hold several, separated by
// commas: see ParseHeader).
func Parse(raw string) *Policy {
	p := &Policy{Raw: strings.TrimSpace(raw), byName: map[string]*Directive{}}
	for _, part := range strings.Split(raw, ";") {
		tokens := strings.Fields(part)
		if len(tokens) == 0 {
			continue
		}
		name := strings.ToLower(tokens[0])
		if p.byName[name] != nil {
			p.Problems = append(p.Problems, "duplicate "+name+" directive: browsers ignore all but the first")
			continue
		}
		d := Directive{Name: name, Sources: tokens[1:]}
		p.Directives = append(p.Directives, d)
		p.byName[name] = &p.Directives[len(p.Directives)-1]
		switch {
		case fetchDirectives[name]:
			p.checkSources(d)
		case otherDirectives[name]:
		case deprecatedDirectives[name] != "":
			p.Deprecated = append(p.Deprecated, name+" ("+deprecatedDirectives[name]+")")
		default:
			p.Problems = append(p.Problems, "unknown directive "+name+" (ignored by browsers)")
		}
	}
	// Re-point byName after appends may have moved the slice.
	for i := range p.Directives {
		p.byName[p.Directives[i].Name] = &p.Directives[i]
	}
	return p
}

// ParseHeader parses a header value, which may hold several policies
// separated by commas (as when a header is repeated).
func ParseHeader(value string, reportOnly bool) []*Policy {
	var out []*Policy
	for _, part := range strings.Split(value, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		p := Parse(part)
		p.ReportOnly = reportOnly
		out = append(out, p)
	}
	return out
}

// ParseMeta parses a policy from a <meta http-equiv> element, noting the
// directives such policies cannot set.
func ParseMeta(content string) *Policy {
	p := Parse(content)
	p.Meta = true
	for _, name := range metaIgnored {
		if p.Get(name) != nil {
			p.Problems = append(p.Problems, name+" is ignored in a <meta> policy (send it as a header)")
		}
	}
	return p
}

func (p *Policy) checkSources(d Directive) {
	for _, s := range d.Sources {
		ls := strings.ToLower(s)
		bare := "'" + ls + "'"
		switch {
		case keywords[ls]:
		case keywords[bare] && !strings.HasPrefix(ls, "'"):
			p.Problems = append(p.Problems, d.Name+": "+s+" must be quoted ('"+ls+"'); unquoted, it is a host name")
		case fetchDirectives[ls] || otherDirectives[ls]:
			p.Problems = append(p.Problems, d.Name+": "+s+" looks like a directive: a semicolon is probably missing before it")
		case strings.HasPrefix(ls, "'nonce-"):
			if !validBase64(strings.TrimSuffix(s[len("'nonce-"):], "'")) || !strings.HasSuffix(s, "'") {
				p.Problems = append(p.Problems, d.Name+": malformed nonce "+s)
			}
		case strings.HasPrefix(ls, "'sha256-") || strings.HasPrefix(ls, "'sha384-") || strings.HasPrefix(ls, "'sha512-"):
			if !validHash(s) {
				p.Problems = append(p.Problems, d.Name+": malformed hash "+s)
			}
		case strings.HasPrefix(ls, "'"):
			p.Problems = append(p.Problems, d.Name+": unknown keyword "+s+" (ignored)")
		}
	}
	others := slices.DeleteFunc(lower(d.Sources), func(s string) bool { return s == "'none'" || s == "'report-sample'" })
	if slices.Contains(lower(d.Sources), "'none'") && len(others) > 0 {
		p.Problems = append(p.Problems, d.Name+": 'none' is ignored when other sources are listed")
	}
}

func lower(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}

func validBase64(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool {
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		return !alnum && !strings.ContainsRune("+/-_=", c)
	})
}

var hashLen = map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}

func validHash(s string) bool {
	inner := strings.TrimSuffix(strings.TrimPrefix(s, "'"), "'")
	alg, val, ok := strings.Cut(inner, "-")
	if !ok || !strings.HasSuffix(s, "'") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(val, "="))
	}
	return err == nil && len(b) == hashLen[strings.ToLower(alg)]
}

// ScriptSources returns the source list that governs script elements: the
// first of script-src-elem, script-src, and default-src present; nil if none
// is (scripts are unrestricted).
func (p *Policy) ScriptSources() []string {
	for _, name := range []string{"script-src-elem", "script-src", "default-src"} {
		if d := p.Get(name); d != nil {
			return lower(d.Sources)
		}
	}
	return nil
}

// attrSources governs inline event handlers: script-src-attr, then
// script-src, then default-src.
func (p *Policy) attrSources() []string {
	for _, name := range []string{"script-src-attr", "script-src", "default-src"} {
		if d := p.Get(name); d != nil {
			return lower(d.Sources)
		}
	}
	return nil
}

// fallback returns the source list for name, falling back to default-src.
func (p *Policy) fallback(name string) ([]string, bool) {
	if d := p.Get(name); d != nil {
		return lower(d.Sources), true
	}
	if d := p.Get("default-src"); d != nil {
		return lower(d.Sources), true
	}
	return nil, false
}

// RestrictsScripts reports whether the policy restricts scripts at all.
func (p *Policy) RestrictsScripts() bool { return p.ScriptSources() != nil }

func hasNonceOrHash(sources []string) bool {
	return slices.ContainsFunc(sources, func(s string) bool {
		return strings.HasPrefix(s, "'nonce-") || strings.HasPrefix(s, "'sha256-") || strings.HasPrefix(s, "'sha384-") ||
			strings.HasPrefix(s, "'sha512-")
	})
}

// Nonces returns the policy's nonce values.
func (p *Policy) Nonces() []string {
	var out []string
	for _, d := range p.Directives {
		for _, s := range d.Sources {
			if strings.HasPrefix(strings.ToLower(s), "'nonce-") {
				out = append(out, strings.TrimSuffix(s[len("'nonce-"):], "'"))
			}
		}
	}
	return out
}

// strictDynamic reports whether 'strict-dynamic' is in effect: with a nonce
// or hash, CSP Level 3 browsers ignore host and scheme sources and
// 'unsafe-inline'.
func strictDynamic(sources []string) bool {
	return slices.Contains(sources, "'strict-dynamic'") && hasNonceOrHash(sources)
}

// AllowsInline reports whether inline script (elements or event handlers)
// runs: 'unsafe-inline' without a nonce or hash (which make browsers ignore
// it), or no script restriction.
func (p *Policy) AllowsInline() bool {
	for _, src := range [][]string{p.ScriptSources(), p.attrSources()} {
		if src == nil {
			return true
		}
		if slices.Contains(src, "'unsafe-inline'") && !hasNonceOrHash(src) {
			return true
		}
	}
	return false
}

// AllowsEval reports whether eval and similar run.
func (p *Policy) AllowsEval() bool {
	src, ok := p.fallback("script-src") // eval is governed by script-src, not script-src-elem
	return !ok || slices.Contains(src, "'unsafe-eval'")
}

// WildcardSources returns the script sources that allow scripts from any
// host: *, and the http:, https:, and data: schemes. They are ignored under
// 'strict-dynamic'.
func (p *Policy) WildcardSources() []string {
	src := p.ScriptSources()
	if src == nil || strictDynamic(src) {
		return nil
	}
	var out []string
	for _, s := range src {
		switch s {
		case "*", "http:", "https:", "data:", "http://*", "https://*":
			out = append(out, s)
		}
	}
	return out
}

// HostSources returns the script sources naming hosts (an allowlist), or
// nil under 'strict-dynamic'.
func (p *Policy) HostSources() []string {
	src := p.ScriptSources()
	if src == nil || strictDynamic(src) {
		return nil
	}
	var out []string
	for _, s := range src {
		if strings.HasPrefix(s, "'") || s == "*" || strings.HasSuffix(s, ":") {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ObjectUnrestricted reports whether plugins (<object>, <embed>) may load
// from anywhere: object-src (or default-src) missing or not 'none'.
func (p *Policy) ObjectUnrestricted() bool {
	src, ok := p.fallback("object-src")
	return !ok || slices.Contains(src, "*") || slices.Contains(src, "data:") || slices.Contains(src, "https:") ||
		slices.Contains(src, "http:")
}

// NonceBased reports whether scripts are allowed by nonce or hash.
func (p *Policy) NonceBased() bool { return hasNonceOrHash(p.ScriptSources()) }

// Class is a summary of a policy's protection against script injection.
type Class string

const (
	ClassStrict    Class = "strict"    // nonces or hashes, no inline or wildcard escape
	ClassAllowlist Class = "allowlist" // 'self' and host allowlists
	ClassWeak      Class = "weak"      // inline script, eval-free but wildcard, or schemes allowed
	ClassNone      Class = "no script restriction"
)

// Classify summarizes the policy.
func (p *Policy) Classify() Class {
	switch {
	case !p.RestrictsScripts():
		return ClassNone
	case p.AllowsInline() || len(p.WildcardSources()) > 0:
		return ClassWeak
	case p.NonceBased() && (strictDynamic(p.ScriptSources()) || len(p.HostSources()) == 0):
		return ClassStrict
	}
	return ClassAllowlist
}
