// Package fieldrule holds what a page, or an API's description, says a
// field takes: its type, range, length, pattern, and choices. From it come
// a value the field takes (so a request isn't refused before it reaches
// the code under test), and values just past each limit (to see whether
// the server has the limit too).
package fieldrule

import (
	"encoding/json"
	"math"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Rule is what a field takes. The zero Rule takes anything.
type Rule struct {
	// Type is the input's type: "number", "email", "date" and so on;
	// "" for text.
	Type     string
	Required bool
	// Min and Max bound a number; nil for none. Step is the granularity
	// (0 for any), counted from Min.
	Min, Max *float64
	Step     float64
	// From and To bound a date or a time, in the input's own format.
	From, To string
	// MinLen and MaxLen bound the length in characters; 0 for none.
	MinLen, MaxLen int
	// Pattern is a JavaScript regular expression the whole value matches.
	Pattern string
	// Options are the values offered, for a choice.
	Options []string
}

// Limits reports whether the rule says more than a type.
func (r Rule) Limits() bool {
	return r.Min != nil || r.Max != nil || r.From != "" || r.To != "" || r.MinLen > 0 || r.MaxLen > 0 || r.Pattern != "" || len(r.Options) > 0
}

// numeric are the types whose value is a number.
func (r Rule) numeric() bool {
	return r.Type == "number" || r.Type == "range" || r.Type == "integer"
}

// layouts are the date and time types' formats.
var layouts = map[string]string{"date": "2006-01-02", "datetime-local": "2006-01-02T15:04", "month": "2006-01", "time": "15:04"}

var emailRE = regexp.MustCompile(`^[^\s@]+@[^\s@]+$`)

// Valid reports whether the field takes v. A pattern Go can't read (one
// with lookahead) is taken as met.
func (r Rule) Valid(v string) bool {
	if v == "" {
		return !r.Required
	}
	if len(r.Options) > 0 {
		for _, o := range r.Options {
			if o == v {
				return true
			}
		}
		return false
	}
	if r.numeric() {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || r.Min != nil && n < *r.Min || r.Max != nil && n > *r.Max {
			return false
		}
		if r.Step > 0 {
			base := 0.0
			if r.Min != nil {
				base = *r.Min
			}
			q := (n - base) / r.Step
			if math.Abs(q-math.Round(q)) > 1e-6 {
				return false
			}
		}
		return true
	}
	if l := layouts[r.Type]; l != "" {
		if _, err := time.Parse(l, v); err != nil {
			return false
		}
		return (r.From == "" || v >= r.From) && (r.To == "" || v <= r.To) // the formats sort as text
	}
	n := utf8.RuneCountInString(v)
	if n < r.MinLen || r.MaxLen > 0 && n > r.MaxLen {
		return false
	}
	switch r.Type {
	case "email":
		if !emailRE.MatchString(v) {
			return false
		}
	case "url":
		if !strings.Contains(v, ":") {
			return false
		}
	}
	if re := r.compiled(); re != nil {
		return re.MatchString(v)
	}
	return true
}

var jsUnicode = regexp.MustCompile(`\\u\{?([0-9a-fA-F]{4,6})\}?`)

// goPattern is the rule's pattern in Go's syntax.
func (r Rule) goPattern() string { return jsUnicode.ReplaceAllString(r.Pattern, `\x{$1}`) }

func (r Rule) compiled() *regexp.Regexp {
	if r.Pattern == "" {
		return nil
	}
	re, err := regexp.Compile(`^(?:` + r.goPattern() + `)$`)
	if err != nil {
		return nil
	}
	return re
}

// Fit returns a value the field takes: guess if it does, else guess
// changed to fit, or one made for the rule. It returns guess when it finds
// none.
func (r Rule) Fit(guess string) string {
	if guess != "" && r.Valid(guess) {
		return guess
	}
	for _, v := range r.candidates(guess) {
		if v != "" && r.Valid(v) {
			return v
		}
	}
	return guess
}

func (r Rule) candidates(guess string) []string {
	if len(r.Options) > 0 {
		return r.Options
	}
	if r.numeric() {
		var out []string
		if r.Min != nil {
			out = append(out, number(*r.Min))
			if r.Max != nil && r.Step == 0 {
				out = append(out, number((*r.Min+*r.Max)/2))
			}
		}
		if r.Max != nil {
			out = append(out, number(*r.Max))
		}
		return append(out, "1", "0")
	}
	if l := layouts[r.Type]; l != "" {
		return []string{r.From, r.To, time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC).Format(l)}
	}
	var out []string
	if r.Pattern != "" {
		out = append(out, []string{"1", "12", "123", "1234", "12345", "123456", "5555550100", "555-555-0100", "(555) 555-0100", "+15555550100",
			"yawast", "Yawast", "YAWAST", "yawast1", "YW", "US", "Ya", "10.00", "2026-01-15", "01/15/2026", "10:00", "#336699",
			"yawast@example.com", "https://example.com/", "example.com", "192.0.2.1"}...)
		out = append(out, generate(r.goPattern())...)
	}
	return append(out, r.resize(guess))
}

// resize pads or cuts a text value to the rule's length.
func (r Rule) resize(v string) string {
	n := utf8.RuneCountInString(v)
	switch {
	case v == "":
		return ""
	case n < r.MinLen:
		pad := strings.Repeat("a", r.MinLen-n)
		if i := strings.IndexByte(v, '@'); i > 0 {
			return v[:i] + pad + v[i:]
		}
		return v + pad
	case r.MaxLen > 0 && n > r.MaxLen:
		if i := strings.IndexByte(v, '@'); r.Type == "email" && i > 0 {
			for _, short := range []string{v[:1] + "@example.com", v[:1] + "@b.co", "a@b"} {
				if len(short) <= r.MaxLen {
					return short
				}
			}
		}
		return string([]rune(v)[:r.MaxLen])
	}
	return v
}

// generate makes strings a pattern matches, with more and more repeats of
// what may repeat, and each of its alternatives.
func generate(pattern string) []string {
	re, err := syntax.Parse(`(?:`+pattern+`)`, syntax.Perl)
	if err != nil {
		return nil
	}
	var out []string
	for alt := range 4 {
		for _, reps := range []int{1, 0, 2, 3, 4, 6, 8, 10, 12, 16, 20, 32} {
			var b strings.Builder
			if write(&b, re, reps, alt, 0) {
				out = append(out, b.String())
			}
		}
	}
	return out
}

const maxGenerated = 512

func write(b *strings.Builder, re *syntax.Regexp, reps, alt, depth int) bool {
	if depth > 40 || b.Len() > maxGenerated {
		return false
	}
	times := func(n int) bool {
		for range n {
			if !write(b, re.Sub[0], reps, alt, depth+1) {
				return false
			}
		}
		return true
	}
	switch re.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
	case syntax.OpCharClass:
		c, ok := pick(re.Rune, b.Len())
		if !ok {
			return false
		}
		b.WriteRune(c)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('a')
	case syntax.OpCapture:
		return write(b, re.Sub[0], reps, alt, depth+1)
	case syntax.OpStar:
		return times(reps)
	case syntax.OpPlus:
		return times(max(reps, 1))
	case syntax.OpQuest:
		return times(min(reps, 1))
	case syntax.OpRepeat:
		n := max(reps, re.Min)
		if re.Max >= 0 {
			n = min(n, re.Max)
		}
		return times(n)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			if !write(b, s, reps, alt, depth+1) {
				return false
			}
		}
	case syntax.OpAlternate:
		return write(b, re.Sub[alt%len(re.Sub)], reps, alt, depth+1)
	}
	return true // anchors and boundaries write nothing
}

// pick chooses a character of a class: a letter, a digit, else its first
// printable one. Neighbours differ, as a rule against repeats may want.
func pick(ranges []rune, at int) (rune, bool) {
	in := func(c rune) bool {
		for i := 0; i+1 < len(ranges); i += 2 {
			if ranges[i] <= c && c <= ranges[i+1] {
				return true
			}
		}
		return false
	}
	for _, set := range []string{"yawast", "YAWAST", "123456789"} {
		for i := range len(set) {
			if c := rune(set[(at+i)%len(set)]); in(c) {
				return c, true
			}
		}
	}
	for c := rune(' '); c < 0x2000; c++ {
		if in(c) {
			return c, true
		}
	}
	return 0, false
}

func number(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// Kinds of limit.
const (
	BelowMin = "minimum"
	AboveMax = "maximum"
	TooLong  = "maximum length"
	TooShort = "minimum length"
	Format   = "format"
	Choice   = "choices"
)

// Break is a value past one of a rule's limits.
type Break struct {
	Kind  string
	Limit string // the limit, as the rule has it
	Value string // just past it
}

// Breaks returns a value past each of the rule's limits, near one it
// takes: just past, never far (nothing that strains the server).
func (r Rule) Breaks(valid string) []Break {
	var out []Break
	add := func(kind, limit, value string) {
		if value != "" && !r.Valid(value) {
			out = append(out, Break{kind, limit, value})
		}
	}
	switch {
	case len(r.Options) > 0:
		// Offered values say what one looks like: the next number, or a
		// word of its own.
		next, nums := 0.0, true
		for _, o := range r.Options {
			if o == "" {
				continue
			}
			n, err := strconv.ParseFloat(o, 64)
			nums = nums && err == nil
			next = max(next, n)
		}
		if nums {
			add(Choice, strings.Join(shown(r.Options), ", "), number(next+7))
		} else {
			add(Choice, strings.Join(shown(r.Options), ", "), "ywother")
		}
	case r.numeric():
		step := r.Step
		if step <= 0 {
			step = 1
		}
		if r.Min != nil {
			v := *r.Min - step
			if *r.Min >= 0 && *r.Min <= 1 {
				// Below one, a quantity of zero often means "remove it":
				// a negative one never means anything.
				v = -max(step, *r.Min)
			}
			add(BelowMin, number(*r.Min), number(v))
		}
		if r.Max != nil && *r.Max < 1e12 {
			add(AboveMax, number(*r.Max), number(*r.Max+step))
		}
	case layouts[r.Type] != "":
		if t, err := time.Parse(layouts[r.Type], r.From); err == nil {
			add(BelowMin, r.From, shift(r.Type, t, -1))
		}
		if t, err := time.Parse(layouts[r.Type], r.To); err == nil {
			add(AboveMax, r.To, shift(r.Type, t, 1))
		}
	default:
		n := utf8.RuneCountInString(valid)
		if r.MaxLen > 0 && r.MaxLen <= maxLongTried && valid != "" {
			long := valid
			if i := strings.IndexByte(valid, '@'); i > 0 && n <= r.MaxLen {
				long = valid[:i] + strings.Repeat("x", r.MaxLen+1-n) + valid[i:]
			} else if n <= r.MaxLen {
				long = valid + strings.Repeat("x", r.MaxLen+1-n)
			}
			if r.compiled() == nil || r.withoutLength().Valid(long) { // breaks this limit alone
				add(TooLong, strconv.Itoa(r.MaxLen), long)
			}
		}
		if r.compiled() != nil && valid != "" {
			for _, v := range []string{valid + "~", "~" + valid, valid + " yw"} {
				if (r.MaxLen == 0 || utf8.RuneCountInString(v) <= r.MaxLen) && !r.compiled().MatchString(v) {
					add(Format, r.Pattern, v)
					break
				}
			}
		}
	}
	return out
}

// maxLongTried is the longest limit tried: past it, a value is a load
// test, not a look at a limit.
const maxLongTried = 5000

func (r Rule) withoutLength() Rule {
	r.MinLen, r.MaxLen = 0, 0
	return r
}

func shown(opts []string) []string {
	var out []string
	for _, o := range opts {
		if o != "" {
			out = append(out, o)
		}
		if len(out) == 8 {
			return append(out, "...")
		}
	}
	return out
}

// shift moves t by one of the type's units.
func shift(typ string, t time.Time, by int) string {
	switch typ {
	case "month":
		t = t.AddDate(0, by, 0)
	case "time":
		u := t.Add(time.Duration(by) * time.Minute)
		if u.Day() != t.Day() {
			return ""
		}
		t = u
	default:
		t = t.AddDate(0, 0, by)
	}
	return t.Format(layouts[typ])
}

// FromAttrs reads an input's rule from its attributes: HTML's own, and
// those the common script validators read (jQuery Unobtrusive Validation's
// data-val-*, which ASP.NET writes; jQuery Validation's data-rule-*;
// Parsley's data-parsley-*; AngularJS's ng-*).
func FromAttrs(typ string, attr func(string) (string, bool)) Rule {
	r := Rule{Type: typ}
	if typ == "text" || typ == "textarea" || typ == "search" {
		r.Type = ""
	}
	get := func(names ...string) string {
		for _, n := range names {
			if v, ok := attr(n); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if v, ok := attr(n); ok && !strings.EqualFold(v, "false") {
				return true
			}
		}
		return false
	}
	r.Required = has("required", "data-val-required", "data-rule-required", "data-parsley-required", "ng-required")
	if a, _ := attr("aria-required"); a == "true" {
		r.Required = true
	}
	// A text input a script takes as a number, or an address.
	if r.Type == "" {
		switch pt := strings.ToLower(get("data-parsley-type")); {
		case has("data-val-number", "data-val-digits", "data-val-range", "data-rule-number", "data-rule-digits") || pt == "number" || pt == "integer" || pt == "digits":
			r.Type = "number"
		case has("data-val-email", "data-rule-email") || pt == "email":
			r.Type = "email"
		case has("data-val-url", "data-rule-url") || pt == "url":
			r.Type = "url"
		}
	}
	lo := get("min", "data-val-range-min", "data-rule-min", "data-parsley-min", "ng-min")
	hi := get("max", "data-val-range-max", "data-rule-max", "data-parsley-max", "ng-max")
	if a, b, ok := pair(get("data-parsley-range", "data-rule-range")); ok {
		lo, hi = a, b
	}
	switch {
	case r.numeric():
		r.Min, r.Max = parse(lo), parse(hi)
		if r.Min != nil && r.Max != nil && *r.Min > *r.Max {
			r.Min, r.Max = nil, nil
		}
		step := get("step")
		if s := parse(step); s != nil && *s > 0 {
			r.Step = *s
		} else if step == "" && typ == "number" {
			r.Step = 1
		}
	case layouts[r.Type] != "":
		if _, err := time.Parse(layouts[r.Type], lo); err == nil {
			r.From = lo
		}
		if _, err := time.Parse(layouts[r.Type], hi); err == nil {
			r.To = hi
		}
	default:
		r.MinLen = count(get("minlength", "data-val-length-min", "data-val-minlength-min", "data-rule-minlength", "data-parsley-minlength", "ng-minlength"))
		r.MaxLen = count(get("maxlength", "data-val-length-max", "data-val-maxlength-max", "data-rule-maxlength", "data-parsley-maxlength", "ng-maxlength"))
		if a, b, ok := pair(get("data-parsley-length", "data-rule-rangelength")); ok {
			r.MinLen, r.MaxLen = count(a), count(b)
		}
		r.Pattern = pattern(get("pattern", "data-val-regex-pattern", "data-rule-pattern", "data-parsley-pattern", "ng-pattern"))
	}
	return r
}

// pattern strips a regular expression literal's slashes, and the anchors
// it needs none of.
func pattern(p string) string {
	if len(p) > 2 && p[0] == '/' {
		if i := strings.LastIndexByte(p, '/'); i > 0 {
			p = p[1:i]
		}
	}
	return p
}

func parse(s string) *float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return nil
	}
	return &f
}

func count(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// pair reads "[6, 10]".
func pair(s string) (string, string, bool) {
	var v []json.Number
	if json.Unmarshal([]byte(s), &v) != nil || len(v) != 2 {
		return "", "", false
	}
	return v[0].String(), v[1].String(), true
}

// FromSchema reads a JSON schema's rule (OpenAPI 2, 3.0, and 3.1).
func FromSchema(s map[string]any) Rule {
	var r Rule
	typ, _ := s["type"].(string)
	if list, ok := s["type"].([]any); ok { // [string, "null"]
		for _, t := range list {
			if v, _ := t.(string); v != "null" && typ == "" {
				typ = v
			}
		}
	}
	num := func(k string) *float64 {
		switch v := s[k].(type) {
		case float64:
			return &v
		case int:
			f := float64(v)
			return &f
		case int64:
			f := float64(v)
			return &f
		case uint64:
			f := float64(v)
			return &f
		}
		return nil
	}
	size := func(k string) int {
		if f := num(k); f != nil && *f > 0 && *f < 1e9 {
			return int(*f)
		}
		return 0
	}
	if list, ok := s["enum"].([]any); ok {
		for _, o := range list {
			switch v := o.(type) {
			case string:
				r.Options = append(r.Options, v)
			case float64:
				r.Options = append(r.Options, number(v))
			case int:
				r.Options = append(r.Options, strconv.Itoa(v))
			}
		}
	}
	switch typ {
	case "integer", "number":
		r.Type, r.Min, r.Max = "number", num("minimum"), num("maximum")
		if typ == "integer" {
			r.Step = 1
		}
		if m := num("multipleOf"); m != nil && *m > 0 {
			r.Step = *m
		}
		unit := r.Step
		if unit == 0 {
			unit = 1
		}
		// 3.0 marks the bound exclusive; 3.1 gives it.
		if x := num("exclusiveMinimum"); x != nil {
			v := *x + unit
			r.Min = &v
		} else if b, _ := s["exclusiveMinimum"].(bool); b && r.Min != nil {
			v := *r.Min + unit
			r.Min = &v
		}
		if x := num("exclusiveMaximum"); x != nil {
			v := *x - unit
			r.Max = &v
		} else if b, _ := s["exclusiveMaximum"].(bool); b && r.Max != nil {
			v := *r.Max - unit
			r.Max = &v
		}
	case "string", "":
		r.MinLen, r.MaxLen = size("minLength"), size("maxLength")
		r.Pattern, _ = s["pattern"].(string)
		if r.Pattern != "" && !(strings.HasPrefix(r.Pattern, "^") && strings.HasSuffix(r.Pattern, "$")) {
			r.Pattern = "" // a schema's matches anywhere: Valid would ask too much
		}
		switch f, _ := s["format"].(string); f {
		case "email", "date":
			r.Type = f
		case "uri", "url":
			r.Type = "url"
		}
	}
	return r
}
