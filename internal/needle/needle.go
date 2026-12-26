// Package needle runs regular expressions only on text that can match them.
// One that looks for an error message anywhere in a page takes milliseconds
// a page, and a scan matches a dozen against each answer; that the page has
// none of the words the messages are made of is known in microseconds.
package needle

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// Regexp is a regular expression, and what every match of it contains.
type Regexp struct {
	*regexp.Regexp
	// needs are strings, in lower case, one of which is in every match,
	// whatever its case; none when that isn't known.
	needs []string
}

// MustCompile is regexp.MustCompile's.
func MustCompile(expr string) *Regexp {
	re := &Regexp{Regexp: regexp.MustCompile(expr)}
	if p, err := syntax.Parse(expr, syntax.Perl); err == nil {
		re.needs = needs(p)
	}
	return re
}

// Text is a text to match, with its lower case, made once.
type Text struct{ text, lower string }

// NewText returns s to match against.
func NewText(s string) Text { return Text{s, strings.ToLower(s)} }

// String is the text.
func (t Text) String() string { return t.text }

// longS is a letter that (?i) takes for an s, and isn't one in lower case.
const longS = "\u017f"

// In reports whether t may hold a match. False is certain.
func (re *Regexp) In(t Text) bool {
	for _, n := range re.needs {
		if strings.Contains(t.lower, n) {
			return true
		}
	}
	return len(re.needs) == 0 || strings.Contains(t.lower, longS)
}

// needs returns strings one of which every match of re contains, in lower
// case; nil when there are none to tell.
func needs(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return needs(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return needs(re.Sub[0])
		}
	case syntax.OpConcat:
		// Any part's will do: the one whose shortest is longest.
		var best []string
		for _, s := range re.Sub {
			if n := needs(s); shortest(n) > shortest(best) {
				best = n
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, s := range re.Sub {
			n := needs(s)
			if len(n) == 0 {
				return nil
			}
			all = append(all, n...)
		}
		return all
	}
	return nil
}

func shortest(ss []string) int {
	n := 0
	for i, s := range ss {
		if i == 0 || len(s) < n {
			n = len(s)
		}
	}
	return n
}
