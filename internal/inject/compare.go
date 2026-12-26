package inject

import (
	"bytes"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	// regions are the stretches that differed between the baselines, by
	// the stable segments around them: whatever is between those (a
	// shop's "also viewed" products, four of forty at random) is left out.
	regions []region
}

// region is a stretch of a page between two runs of stable segments
// (before and after, each unique in the baselines; empty for the page's
// start or end).
type region struct{ before, after []string }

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
	c.regions = changedRegions(sa, sb)
	// A section of a page, not the page: what's left must be a page.
	if ma, mb := c.mask(sa), c.mask(sb); len(c.regions) > 0 &&
		(min(len(ma), len(mb)) < minStableSegments || float64(len(ma)) < minStableShare*float64(len(sa))) {
		c.regions = nil
	}
	sa, sb = c.mask(sa), c.mask(sb)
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

// Learn adds what differs between a and b (another pair of baselines) to
// what the Comparer ignores, and returns it. Two loads of a page that
// varies at random can agree on part of what varies by chance (xenon's
// store showed "61 people are viewing this now" twice running, one in 59),
// and a third load then looks changed; learning from a third baseline makes
// that chance's square.
func (c *Comparer) Learn(a, b *httpx.Exchange) *Comparer {
	o := NewComparer(a, b, c.strip...)
	c.regions = append(c.regions, o.regions...)
	c.templates = append(c.templates, o.templates...)
	for k := range o.exact {
		c.exact[k] = true
	}
	return c
}

// Clone returns a copy that learns apart from c.
func (c *Comparer) Clone() *Comparer {
	exact := make(map[string]bool, len(c.exact))
	for k := range c.exact {
		exact[k] = true
	}
	return &Comparer{exact: exact, templates: slices.Clone(c.templates), strip: slices.Clone(c.strip), regions: slices.Clone(c.regions)}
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
func (c *Comparer) Stable() bool { return len(c.exact) == 0 && len(c.regions) == 0 }

// Same reports whether x and y have the same status and the same static
// content. extra lists additional injected values to strip.
func (c *Comparer) Same(x, y *httpx.Exchange, extra ...string) bool {
	if x.Response.StatusCode != y.Response.StatusCode {
		return false
	}
	// Not found is not found: what a missing page shows around it says
	// nothing of the input (BookStack's lists random books, a scan's own
	// among them: a code injection and two NoSQL injections, all 404s
	// against a draft already published). A status that changes (404 to
	// 200) still counts.
	if s := x.Response.StatusCode; s == http.StatusNotFound || s == http.StatusGone {
		return true
	}
	var sx, sy []string
	for _, s := range c.mask(c.ordered(x, extra)) {
		if !c.dynamic(s) {
			sx = append(sx, s)
		}
	}
	for _, s := range c.mask(c.ordered(y, extra)) {
		if !c.dynamic(s) {
			sy = append(sy, s)
		}
	}
	return len(difference(sx, sy)) == 0 && len(difference(sy, sx)) == 0
}

// ordered splits a body into lines and tag boundaries, after removing
// injected values in their common encodings.
func (c *Comparer) ordered(ex *httpx.Exchange, extra []string) []string {
	body := PlainEntities(string(ex.Body))
	for _, v := range append(append([]string{}, c.strip...), extra...) {
		// Letters and digits are left as they are by every encoding: a page
		// without v's has v in none.
		if v == "" || !strings.Contains(body, longestWord(v)) {
			continue
		}
		// Encoded twice too: a page's return URL carrying the query
		// (Gitea's /user/login?redirect_to=...%26q%3de%252A), in either
		// case of hex digit.
		for _, enc := range encodings(v) {
			body = strings.ReplaceAll(body, enc, "")
		}
	}
	// How long the server took, which most pages that show it (Gitea's
	// footer: "Page: 12ms Template: 1ms") vary at random, too briefly to
	// become a template.
	body = duration.ReplaceAllString(body, "${1}#")
	body = maskEpochs(body)
	body = hexToken.ReplaceAllString(body, "#token#")
	var out []string
	for _, line := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '>' }) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// encodings are v as pages write it, v itself among them.
func encodings(v string) []string {
	once := url.QueryEscape(v)
	twice := url.QueryEscape(once)
	return append(htmlEscapings(v), v, once, url.PathEscape(v), quotesDropped.Replace(v),
		quotesSlashed.Replace(v), twice, lowerHex(once), lowerHex(twice))
}

// longestWord is the longest run of letters and digits in v, "" for none.
func longestWord(v string) string {
	best, start := "", 0
	for i := 0; i <= len(v); i++ {
		if i < len(v) && (v[i] >= '0' && v[i] <= '9' || v[i] >= 'A' && v[i] <= 'Z' || v[i] >= 'a' && v[i] <= 'z') {
			continue
		}
		if i-start > len(best) {
			best = v[start:i]
		}
		start = i + 1
	}
	return best
}

// plainEntity is a letter, digit, or an address's punctuation written as a
// numeric entity, which none of them needs.
var plainEntity = regexp.MustCompile(`&#(?:0*(\d{2,3})|[xX]0*([0-9a-fA-F]{2}));`)

// PlainEntities writes letters, digits, and "@.-_+:" given as numeric
// entities as themselves. WordPress hides email addresses from harvesters
// so (antispambot), choosing the characters at random at each load: the
// same address, and the same page. Quotes and angle brackets are left.
func PlainEntities(body string) string {
	if !strings.Contains(body, "&#") {
		return body
	}
	return plainEntity.ReplaceAllStringFunc(body, func(m string) string {
		sub := plainEntity.FindStringSubmatch(m)
		digits, base := sub[1], 10
		if digits == "" {
			digits, base = sub[2], 16
		}
		n, err := strconv.ParseUint(digits, base, 8)
		if err != nil || n >= unicode.MaxASCII {
			return m
		}
		if c := rune(n); unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("@.-_+:", c) {
			return string(c)
		}
		return m
	})
}

// quoteEscapes rewrite Go's escaped quotes (&#34; &#39;) as other
// languages' templates write them: PHP's htmlspecialchars (&quot; &#039;,
// Cacti's filter echo), Python's html.escape (&quot; &#x27;), and &apos;.
var quoteEscapes = []*strings.Replacer{
	strings.NewReplacer("&#34;", "&quot;"), // Rails's ERB: &#39; and &quot;
	strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#039;"),
	strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#x27;"),
	strings.NewReplacer("&#34;", "&quot;", "&#39;", "&apos;"),
}

// quotesDropped and quotesSlashed are a value as apps often echo one after
// sanitizing it: its quotes removed (Cacti's refresh URL echoes a filter
// that way), or backslashed (PHP's addslashes).
var (
	quotesDropped = strings.NewReplacer(`"`, "", "'", "")
	quotesSlashed = strings.NewReplacer(`"`, `\"`, "'", `\'`)
)

// htmlEscapings are v HTML-escaped as the common templates do it, each
// distinct: a reflected payload a page echoes escaped is removed whichever
// way its quotes were written.
func htmlEscapings(v string) []string {
	base := html.EscapeString(v)
	out := []string{base}
	for _, r := range quoteEscapes {
		if e := r.Replace(base); e != base && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// hexToken is a run of 32 or more hex digits (an MD5 or SHA hash): a CSRF
// token, a session's hash, a nonce. One a page shows only in some answers
// (Cacti's second csrfMagicToken, on an empty result) can't be learned from
// the baselines; no injected condition shows as one.
var hexToken = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)

// epoch is a Unix time in seconds or milliseconds.
var epoch = regexp.MustCompile(`\b1\d{9}(?:\d{3})?\b`)

// maskEpochs hides the Unix times within a week of now that a page shows
// (Cacti's graph_start and graph_end, a cache-buster): they move with the
// clock, and baselines loaded within one second don't show it.
func maskEpochs(body string) string {
	now := time.Now().Unix()
	return epoch.ReplaceAllStringFunc(body, func(m string) string {
		n, err := strconv.ParseInt(m, 10, 64)
		if err != nil {
			return m
		}
		if len(m) == 13 {
			n /= 1000
		}
		if d := n - now; d > -7*86400 && d < 7*86400 {
			return "#epoch#"
		}
		return m
	})
}

// duration is a time a page reports it took: 12ms, 0.3s, 340µs.
var duration = regexp.MustCompile(`(^|[^\w.])\d+(?:\.\d+)?\s?(?:ms|µs|us|ns|s)\b`)

// maxDiffCells bounds the work of aligning two baselines (their middle,
// after the common start and end); larger pages keep segment templates
// alone.
const maxDiffCells = 4_000_000

// minStableSegments and minStableShare are what's left of a page with its
// changing regions left out, at least: a page that is random throughout
// (a soft 404 with tokens) has no regions, and differs as it did.
const (
	minStableSegments = 4
	minStableShare    = 0.25
)

// maxRegionShare is how much of a page a changing region may be: more is
// a page that changes throughout, not a section of it.
const maxRegionShare = 0.75

// changedRegions aligns two baselines' segments and returns, for each
// stretch where they differ, the stable segments before and after it.
func changedRegions(a, b []string) []region {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	if len(ma) == 0 && len(mb) == 0 {
		return nil
	}
	if len(ma)*len(mb) > maxDiffCells {
		return nil
	}
	// Longest common subsequence of the middles.
	n, m := len(ma), len(mb)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if ma[i] == mb[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	// The stretches of a (by index in a) that differ.
	type span struct{ from, to int }
	var spans []span
	i, j, start := 0, 0, -1
	flush := func(at int) {
		if start >= 0 {
			spans = append(spans, span{pre + start, pre + at})
			start = -1
		}
	}
	for i < n || j < m {
		switch {
		case i < n && j < m && ma[i] == mb[j]:
			flush(i)
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			if start < 0 {
				start = i
			}
			j++
		default:
			if start < 0 {
				start = i
			}
			i++
		}
	}
	flush(n)
	// Each stretch grows to the contents of the element holding it (the
	// "also viewed" <section>, not the products that happened to be in
	// both baselines), then out to segments unique in both: inside
	// a changing list, the diff pairs its repeated parts (<li>, a price's
	// <span>) between different items, leaving short stretches between
	// them that nothing unique bounds. Stretches that then meet are one.
	level := nesting(a)
	// Stretches in sibling elements of one parent (a list's items, apart
	// from one the baselines happened to share) are the parent's contents.
	for k := range spans {
		spans[k].from, spans[k].to = enclose(a, level, spans[k].from, spans[k].to)
	}
	type parent struct{ from, to int }
	parents := map[parent]int{}
	parentOf := make([]parent, len(spans))
	for k, sp := range spans {
		f, t := enclose(a, level, max(sp.from-1, 0), min(sp.to+1, len(a)))
		parentOf[k] = parent{f, t}
		parents[parentOf[k]]++
	}
	for k := range spans {
		if p := parentOf[k]; parents[p] >= 2 {
			spans[k].from, spans[k].to = p.from, p.to
		}
	}
	for k := range spans {
		spans[k].from, spans[k].to = enclose(a, level, spans[k].from, spans[k].to)
		for spans[k].from > 0 {
			if _, ok := anchor(a, b, spans[k].from, -1); ok {
				break
			}
			spans[k].from--
		}
		for spans[k].to < len(a) {
			if _, ok := anchor(a, b, spans[k].to, 1); ok {
				break
			}
			spans[k].to++
		}
	}
	var merged []span
	for _, sp := range spans {
		if l := len(merged); l > 0 && sp.from <= merged[l-1].to {
			merged[l-1].to = max(merged[l-1].to, sp.to)
			continue
		}
		merged = append(merged, sp)
	}
	var out []region
	for _, sp := range merged {
		if float64(sp.to-sp.from) > maxRegionShare*float64(len(a)) {
			return nil
		}
		before, ok1 := anchor(a, b, sp.from, -1)
		after, ok2 := anchor(a, b, sp.to, 1)
		if !ok1 || !ok2 {
			continue
		}
		out = append(out, region{before, after})
	}
	return out
}

// anchor is the shortest run of up to three segments next to a stretch
// (ending before index at, or starting at it) found exactly once in each
// baseline; nil, true at the page's start or end.
func anchor(a, b []string, at, dir int) ([]string, bool) {
	for k := 1; k <= 3; k++ {
		var run []string
		if dir < 0 {
			if at-k < 0 {
				if at == 0 {
					return nil, true
				}
				break
			}
			run = a[at-k : at]
		} else {
			if at+k > len(a) {
				if at == len(a) {
					return nil, true
				}
				break
			}
			run = a[at : at+k]
		}
		if count(a, run) == 1 && count(b, run) == 1 {
			return run, true
		}
	}
	return nil, false
}

// index is where run starts in s at or after from, or -1.
func index(s, run []string, from int) int {
	for i := from; i+len(run) <= len(s); i++ {
		match := true
		for k := range run {
			if s[i+k] != run[k] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func count(s, run []string) int {
	n := 0
	for i := index(s, run, 0); i >= 0; i = index(s, run, i+1) {
		n++
	}
	return n
}

// mask leaves out what's between each region's anchors, where s has them
// (a page without them, an error page, is compared whole).
func (c *Comparer) mask(s []string) []string {
	for _, r := range c.regions {
		from := 0
		if r.before != nil {
			i := index(s, r.before, 0)
			if i < 0 {
				continue
			}
			from = i + len(r.before)
		}
		to := len(s)
		if r.after != nil {
			j := index(s, r.after, from)
			if j < 0 {
				continue
			}
			to = j
		}
		s = append(s[:from:from], s[to:]...)
	}
	return s
}

// voidTags have no closing tag.
var voidTags = map[string]bool{"br": true, "img": true, "input": true, "meta": true, "link": true, "hr": true, "area": true,
	"base": true, "col": true, "embed": true, "source": true, "track": true, "wbr": true, "param": true}

// nesting is each segment's depth in the page's elements: an element's
// opening and closing tags at its parent's depth, its contents one deeper.
func nesting(s []string) []int {
	level := make([]int, len(s))
	depth := 0
	for i, seg := range s {
		switch {
		case strings.HasPrefix(seg, "</"):
			depth = max(depth-1, 0)
			level[i] = depth
		case isClosing(seg):
			// Text, then its element's end: the text is inside it.
			level[i] = depth
			depth = max(depth-1, 0)
		case strings.HasPrefix(seg, "<") && !strings.HasPrefix(seg, "<!") && !strings.HasPrefix(seg, "<?") && !strings.HasSuffix(seg, "/"):
			level[i] = depth
			if !voidTags[tagName(seg)] {
				depth++
			}
		default:
			level[i] = depth
		}
	}
	return level
}

// enclose widens a stretch [from, to) to the contents of the smallest
// element holding all of it.
func enclose(s []string, level []int, from, to int) (int, int) {
	if from >= to || to > len(s) {
		return from, to
	}
	m := level[from]
	for _, l := range level[from:to] {
		m = min(m, l)
	}
	if m == 0 {
		return from, to
	}
	open := -1
	for i := from - 1; i >= 0; i-- {
		if level[i] < m {
			if level[i] == m-1 && strings.HasPrefix(s[i], "<") && !isClosing(s[i]) {
				open = i
			}
			break
		}
	}
	closeAt := -1
	for j := to; j < len(s); j++ {
		if level[j] < m {
			if level[j] == m-1 && isClosing(s[j]) {
				closeAt = j
			}
			break
		}
	}
	if open < 0 || closeAt < 0 {
		return from, to
	}
	return open + 1, closeAt
}

// tagName is a tag segment's element name, lower-cased ("<li class=x" is li).
func tagName(seg string) string {
	end := 1
	for end < len(seg) && seg[end] != ' ' && seg[end] != '\t' && seg[end] != '\n' && seg[end] != '/' {
		end++
	}
	return strings.ToLower(seg[1:end])
}

// isClosing reports whether a segment ends an element: "</li", or text
// and its element's end together ("Lamp</a": segments split at ">").
func isClosing(seg string) bool {
	return strings.HasPrefix(seg, "</") || (!strings.HasPrefix(seg, "<") && strings.Contains(seg, "</"))
}

// percentHex is a percent-encoded byte.
var percentHex = regexp.MustCompile(`%[0-9A-F]{2}`)

// lowerHex writes s's percent-encodings with lower-case hex digits.
func lowerHex(s string) string { return percentHex.ReplaceAllStringFunc(s, strings.ToLower) }

// Bounds on DiffLines.
const (
	maxDiffLines   = 20
	maxDiffLineLen = 160
)

// DiffLines lists the lines that differ between a and b as a comparison
// sees them (strip's values and their encodings removed, durations and
// tokens masked): "- " a line only a has, "+ " one only b has. For a
// finding's evidence (Evidence.Diff): what the comparison found, from the
// whole answers.
func DiffLines(a, b *httpx.Exchange, strip ...string) []string {
	if a == nil || b == nil {
		return nil
	}
	c := &Comparer{}
	la, lb := c.ordered(a, strip), c.ordered(b, strip)
	inA, inB := map[string]bool{}, map[string]bool{}
	for _, l := range la {
		inA[l] = true
	}
	for _, l := range lb {
		inB[l] = true
	}
	var out []string
	seen := map[string]bool{}
	add := func(prefix, l string) {
		if len(out) >= maxDiffLines || seen[prefix+l] {
			return
		}
		seen[prefix+l] = true
		if len(l) > maxDiffLineLen {
			l = l[:maxDiffLineLen] + "…"
		}
		out = append(out, prefix+l)
	}
	for _, l := range la {
		if !inB[l] {
			add("- ", l)
		}
	}
	for _, l := range lb {
		if !inA[l] {
			add("+ ", l)
		}
	}
	return out
}

// LineSimilarity is the share of lines two bodies have in common (2·common /
// total, as difflib's quick_ratio): 1 for the same lines in any order.
func LineSimilarity(a, b []byte) float64 {
	la, lb := bytes.Split(a, []byte("\n")), bytes.Split(b, []byte("\n"))
	if len(la)+len(lb) == 0 {
		return 1
	}
	count := map[string]int{}
	for _, l := range lb {
		count[string(bytes.TrimSpace(l))]++
	}
	common := 0
	for _, l := range la {
		if k := string(bytes.TrimSpace(l)); count[k] > 0 {
			count[k]--
			common++
		}
	}
	return 2 * float64(common) / float64(len(la)+len(lb))
}
