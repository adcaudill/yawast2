package inject

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// Comparer decides whether two responses show "the same page", ignoring
// content that changes between identical requests (timestamps, nonces,
// random text) and the values the scanner itself injected.
//
// It is built from two baseline responses to the same request. Segments
// (lines and tag boundaries) that differ between them are paired up, and the
// common text around each changing part becomes a template, so later values
// in the same slot (a different timestamp, a new token) are also ignored.
type Comparer struct {
	exact     map[string]bool
	templates []template
	strip     []string
}

type template struct{ prefix, suffix string }

func (t template) match(s string) bool {
	return len(s) >= len(t.prefix)+len(t.suffix) && strings.HasPrefix(s, t.prefix) && strings.HasSuffix(s, t.suffix)
}

// minTemplate is the least fixed text a template needs; shorter ones would
// match almost anything.
const minTemplate = 4

// NewComparer builds a Comparer from two baseline responses. strip lists
// injected values to remove from every response before comparison.
func NewComparer(a, b *httpx.Exchange, strip ...string) *Comparer {
	c := &Comparer{exact: map[string]bool{}, strip: strip}
	sa, sb := c.ordered(a, nil), c.ordered(b, nil)
	onlyA, onlyB := difference(sa, sb), difference(sb, sa)
	for i := 0; i < len(onlyA) || i < len(onlyB); i++ {
		switch {
		case i < len(onlyA) && i < len(onlyB):
			if t, ok := makeTemplate(onlyA[i], onlyB[i]); ok {
				c.templates = append(c.templates, t)
			}
			c.exact[onlyA[i]], c.exact[onlyB[i]] = true, true
		case i < len(onlyA):
			c.exact[onlyA[i]] = true
		default:
			c.exact[onlyB[i]] = true
		}
	}
	return c
}

// makeTemplate extracts the common prefix and suffix of two segments, cut
// back to a word boundary so the varying token is excluded entirely.
func makeTemplate(a, b string) (template, bool) {
	p := 0
	for p < len(a) && p < len(b) && a[p] == b[p] {
		p++
	}
	for p > 0 && isWord(a[p-1]) {
		p--
	}
	s := 0
	for s < len(a)-p && s < len(b)-p && a[len(a)-1-s] == b[len(b)-1-s] {
		s++
	}
	for s > 0 && isWord(a[len(a)-s]) {
		s--
	}
	t := template{prefix: a[:p], suffix: a[len(a)-s:]}
	return t, len(t.prefix)+len(t.suffix) >= minTemplate
}

// isWord reports whether c can be part of a varying token: anything but
// whitespace and delimiters, so "10:01", "a1b2-c3", and "1.5s" vary as a unit.
func isWord(c byte) bool {
	return !unicode.IsSpace(rune(c)) && !strings.ContainsRune(`<>"'=(){}[],;`, rune(c))
}

func difference(a, b []string) []string {
	counts := map[string]int{}
	for _, s := range b {
		counts[s]++
	}
	var out []string
	for _, s := range a {
		if counts[s] > 0 {
			counts[s]--
			continue
		}
		out = append(out, s)
	}
	return out
}

func (c *Comparer) dynamic(s string) bool {
	if c.exact[s] {
		return true
	}
	for _, t := range c.templates {
		if t.match(s) {
			return true
		}
	}
	return false
}

// Stable reports whether the baselines were identical; boolean inference is
// least reliable on pages with many dynamic segments.
func (c *Comparer) Stable() bool { return len(c.exact) == 0 }

// Same reports whether x and y have the same status and the same static
// content. extra lists additional injected values to strip.
func (c *Comparer) Same(x, y *httpx.Exchange, extra ...string) bool {
	if x.Response.StatusCode != y.Response.StatusCode {
		return false
	}
	var sx, sy []string
	for _, s := range c.ordered(x, extra) {
		if !c.dynamic(s) {
			sx = append(sx, s)
		}
	}
	for _, s := range c.ordered(y, extra) {
		if !c.dynamic(s) {
			sy = append(sy, s)
		}
	}
	return len(difference(sx, sy)) == 0 && len(difference(sy, sx)) == 0
}

// ordered splits a body into lines and tag boundaries, after removing
// injected values in their common encodings.
func (c *Comparer) ordered(ex *httpx.Exchange, extra []string) []string {
	body := string(ex.Body)
	for _, v := range append(append([]string{}, c.strip...), extra...) {
		if v == "" {
			continue
		}
		for _, enc := range []string{v, html.EscapeString(v), url.QueryEscape(v), url.PathEscape(v)} {
			body = strings.ReplaceAll(body, enc, "")
		}
	}
	// How long the server took, which most pages that show it (Gitea's
	// footer: "Page: 12ms Template: 1ms") vary at random, too briefly to
	// become a template.
	body = duration.ReplaceAllString(body, "${1}#")
	var out []string
	for _, line := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '>' }) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// duration is a time a page reports it took: 12ms, 0.3s, 340µs.
var duration = regexp.MustCompile(`(^|[^\w.])\d+(?:\.\d+)?\s?(?:ms|µs|us|ns|s)\b`)
