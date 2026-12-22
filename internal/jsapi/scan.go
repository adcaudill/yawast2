package jsapi

import "strings"

// Scanning minified JavaScript: balanced brackets, string literals, and
// top-level splits. Not a parser: enough to read the expressions that build
// a request's URL, which stay within one statement.

// skipString returns the index just past the string literal (or template)
// starting at s[i], which is its quote.
func skipString(s string, i int) int {
	q := s[i]
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case q:
			return j + 1
		case '\n':
			if q != '`' {
				return j
			}
		case '$':
			if q == '`' && j+1 < len(s) && s[j+1] == '{' {
				j = matchClose(s, j+1) - 1
			}
		}
	}
	return len(s)
}

// matchClose returns the index just past the bracket closing the one at
// s[i] ('(', '[' or '{'), or len(s).
func matchClose(s string, i int) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch c := s[j]; c {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}

// exprEnd returns the index where the expression starting at s[i] ends: at
// a top-level ',' ';' or a closing bracket it didn't open.
func exprEnd(s string, i int) int {
	for j := i; j < len(s); j++ {
		switch c := s[j]; c {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			j = matchClose(s, j) - 1
		case ')', ']', '}', ',', ';':
			return j
		}
	}
	return len(s)
}

// splitTop splits s at each top-level occurrence of sep (outside strings
// and brackets).
func splitTop(s string, sep byte) []string {
	var out []string
	start := 0
	for j := 0; j < len(s); j++ {
		switch c := s[j]; c {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			j = matchClose(s, j) - 1
		default:
			if c == sep {
				out = append(out, s[start:j])
				start = j + 1
			}
		}
	}
	return append(out, s[start:])
}

// splitPlus splits s at top-level binary '+' (not "++", not "+=").
func splitPlus(s string) []string {
	var out []string
	start := 0
	for j := 0; j < len(s); j++ {
		switch c := s[j]; c {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			j = matchClose(s, j) - 1
		case '+':
			if j+1 < len(s) && (s[j+1] == '+' || s[j+1] == '=') {
				j++
				continue
			}
			if j > 0 && s[j-1] == '+' {
				continue
			}
			out = append(out, s[start:j])
			start = j + 1
		}
	}
	return append(out, s[start:])
}

// ternary splits a top-level "c ? a : b" into a and b; ok is false when s
// isn't one. "?." and "??" aren't its '?'.
func ternary(s string) (a, b string, ok bool) {
	q := -1
	depth := 0 // nested ternaries inside a
	for j := 0; j < len(s); j++ {
		switch c := s[j]; c {
		case '"', '\'', '`':
			j = skipString(s, j) - 1
		case '(', '[', '{':
			j = matchClose(s, j) - 1
		case '?':
			if j+1 < len(s) && (s[j+1] == '.' || s[j+1] == '?') {
				j++
				continue
			}
			if q < 0 {
				q = j
			} else {
				depth++
			}
		case ':':
			if q < 0 {
				continue
			}
			if depth > 0 {
				depth--
				continue
			}
			return s[q+1 : j], s[j+1:], true
		}
	}
	return "", "", false
}

// unquote returns a string literal's text, with the escapes a path uses
// (\/, \", \') read; ok is false when s isn't one whole literal.
func unquote(s string) (string, bool) {
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') || s[len(s)-1] != s[0] || skipString(s, 0) != len(s) {
		return "", false
	}
	body := s[1 : len(s)-1]
	if !strings.Contains(body, `\`) {
		return body, true
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && i+1 < len(body) {
			i++
			switch body[i] {
			case 'n', 't', 'r':
				b.WriteByte(' ')
			case 'u':
				if i+4 < len(body) && strings.EqualFold(body[i+1:i+5], "002f") {
					b.WriteByte('/')
					i += 4
				} else {
					b.WriteByte('?')
				}
			default:
				b.WriteByte(body[i])
			}
			continue
		}
		b.WriteByte(body[i])
	}
	return b.String(), true
}

// stripParens removes parentheses around the whole of s.
func stripParens(s string) string {
	for len(s) > 1 && s[0] == '(' && matchClose(s, 0) == len(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}
