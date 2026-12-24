package logic

import (
	"bytes"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// A page is a response read for what it shows.
type page struct {
	ex     *httpx.Exchange
	root   *html.Node
	lines  []string            // the text, a line for each block
	inputs map[string][]string // the forms' values, by field name
}

func read(ex *httpx.Exchange) *page {
	root, err := html.Parse(bytes.NewReader(ex.Body))
	if err != nil {
		return nil
	}
	p := &page{ex: ex, root: root, inputs: map[string][]string{}}
	p.lines = linesOf(root)
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type != "submit" {
				p.inputs[fl.Name] = append(p.inputs[fl.Name], fl.Value)
			}
		}
	}
	return p
}

// fetched reports a page that was asked for, rather than the answer to a
// submission, which may only repeat it.
func (p *page) fetched() bool { return p.ex.Request.Method == http.MethodGet }

var skipped = map[string]bool{"script": true, "style": true, "noscript": true, "template": true, "head": true, "textarea": true, "select": true}

var inline = map[string]bool{"a": true, "b": true, "i": true, "em": true, "strong": true, "span": true, "small": true, "u": true,
	"code": true, "label": true, "time": true, "sup": true, "sub": true, "font": true, "mark": true, "abbr": true, "bdi": true, "data": true}

func linesOf(n *html.Node) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if s := strings.Join(strings.Fields(b.String()), " "); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			return
		}
		if n.Type == html.ElementNode && skipped[n.Data] {
			return
		}
		block := n.Type == html.ElementNode && !inline[n.Data]
		if block {
			flush()
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if block {
			flush()
		}
	}
	walk(n)
	flush()
	return out
}

// has reports whether the page shows text s, or a form on it holds s.
func (p *page) has(s string) bool {
	if s == "" {
		return false
	}
	return slices.ContainsFunc(p.lines, func(l string) bool { return strings.Contains(l, squash(s)) }) || p.holds(s)
}

func (p *page) holds(s string) bool {
	for _, vs := range p.inputs {
		for _, v := range vs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	return false
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// maxRecord bounds the text taken as one record's: past it, the element is
// the page.
const maxRecord = 1500

// marker is text this check made (see text).
var marker = regexp.MustCompile(`yw[a-z]{6,}`)

// record returns the lines of the element that shows the record marked m,
// the largest that shows no other record of the scan's.
func (p *page) record(m string) (*html.Node, []string) {
	var at *html.Node
	var find func(*html.Node)
	find = func(n *html.Node) {
		if at != nil || n.Type == html.ElementNode && skipped[n.Data] {
			return
		}
		if n.Type == html.TextNode && strings.Contains(n.Data, m) {
			at = n.Parent
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			find(c)
		}
	}
	find(p.root)
	if at == nil {
		return nil, nil
	}
	best := linesOf(at)
	for n := at.Parent; n != nil && n.Type == html.ElementNode && n.Data != "body" && n.Data != "html"; n = n.Parent {
		ls := linesOf(n)
		all := strings.Join(ls, " ")
		others := slices.ContainsFunc(marker.FindAllString(all, -1), func(s string) bool {
			return !strings.Contains(s, m) && !strings.Contains(m, s)
		})
		// A row or an item is a whole record; its siblings are others',
		// whoever made them.
		if others || len(all) > maxRecord {
			break
		}
		at, best = n, ls
		if n.Data == "tr" || n.Data == "li" || n.Data == "article" {
			break
		}
	}
	return at, best
}

// links are the links in an element that may be followed.
func links(base *url.URL, n *html.Node) []*url.URL {
	var b bytes.Buffer
	if n == nil || html.Render(&b, n) != nil {
		return nil
	}
	ls, _ := htmlx.ParseLinks(base, b.Bytes())
	var out []*url.URL
	for _, l := range ls {
		if l.Anchor && strings.EqualFold(l.URL.Host, base.Host) &&
			!inject.HazardOf(http.MethodGet, l.URL, inject.Signals{Labels: []string{l.Text}, Confirms: l.Confirms}).Found() {
			out = append(out, l.URL)
		}
	}
	return out
}

// shownAs matches a value as pages show it: a number with separators, a
// currency, or trailing zeros; a date in the common orders; text as it is.
// Its first and last groups are what surrounds it.
func shownAs(v string) *regexp.Regexp {
	const before, after = `(^|[^\w.,−-])`, `($|[^\w.,]|[.,](?:$|\D))`
	if n, err := strconv.ParseFloat(v, 64); err == nil && !math.IsInf(n, 0) {
		sign := ""
		if n < 0 {
			sign = `[-−]\s?`
		}
		whole, frac, _ := strings.Cut(strconv.FormatFloat(math.Abs(n), 'f', -1, 64), ".")
		var b strings.Builder
		for i, c := range whole {
			if i > 0 && (len(whole)-i)%3 == 0 {
				b.WriteString(`[,.\s]?`)
			}
			b.WriteRune(c)
		}
		if frac != "" {
			b.WriteString(`[.,]` + frac + `0*`)
		} else {
			b.WriteString(`(?:[.,]0+)?`)
		}
		return regexp.MustCompile(before + sign + `(?:[$€£¥]\s?)?` + b.String() + after)
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		var alts []string
		for _, l := range []string{"2006-01-02", "01/02/2006", "1/2/2006", "02/01/2006", "2/1/2006", "02.01.2006", "2006/01/02", "Jan 2, 2006",
			"January 2, 2006", "2 January 2006", "2 Jan 2006", "02-01-2006", "Jan. 2, 2006"} {
			alts = append(alts, regexp.QuoteMeta(t.Format(l)))
		}
		return regexp.MustCompile(before + `(?:` + strings.Join(alts, "|") + `)` + after)
	}
	return regexp.MustCompile(`(^|\W)` + regexp.QuoteMeta(squash(v)) + `($|\W)`)
}

func shows(lines []string, v string) (string, bool) {
	re := shownAs(v)
	for _, l := range lines {
		if re.MatchString(l) {
			return l, true
		}
	}
	return "", false
}

// same reports whether a form's value is v, as a number if both are.
func same(have, v string) bool {
	if have == v {
		return true
	}
	a, err1 := strconv.ParseFloat(have, 64)
	b, err2 := strconv.ParseFloat(v, 64)
	return err1 == nil && err2 == nil && a == b
}

func anySame(vs []string, v string) bool {
	return slices.ContainsFunc(vs, func(s string) bool { return same(s, v) })
}

// complains matches what a page says of a value it refuses.
var complains = regexp.MustCompile(`(?i)\b(?:error|invalid|not valid|not allowed|must (?:be|not|have)|cannot|can't|at least|at most|between|greater than|less than|` +
	`too (?:long|short|many|few|large|small|high|low)|out of range|maximum|minimum|required|please (?:enter|choose|select|check|correct)|refused|rejected|failed|not (?:a )?(?:available|recognized|permitted|supported)|exceeds?)\b`)

const blank = "§"

// alike compares the answers to two submissions that differ in one value:
// a line that shows the good value in one, and the bad one in the other,
// in the same words. It returns the line showing the bad value; "" when
// there is none, or when the second says something the first doesn't that
// reads as a refusal.
func alike(a, b *page, good, bad string) string {
	reGood, reBad := shownAs(good), shownAs(bad)
	mask := func(l string, re *regexp.Regexp) string {
		return marker.ReplaceAllString(re.ReplaceAllString(l, "${1}"+blank+"${2}"), "@")
	}
	before, had := map[string]bool{}, map[string]bool{}
	for _, l := range a.lines {
		before[marker.ReplaceAllString(l, "@")] = true
		if m := mask(l, reGood); strings.Contains(m, blank) {
			had[m] = true
		}
	}
	line := ""
	for _, l := range b.lines {
		if before[marker.ReplaceAllString(l, "@")] {
			continue
		}
		if complains.MatchString(l) && !had[mask(l, reBad)] {
			return ""
		}
		if m := mask(l, reBad); line == "" && strings.Contains(m, blank) && had[m] {
			line = l
		}
	}
	return line
}
