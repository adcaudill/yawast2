package inject

import (
	"regexp"
	"strings"
)

// What an input's name or value says it holds, for checks to test only
// inputs that can reach what they test.

var (
	// pathName names an input that holds a file or a path.
	pathName = regexp.MustCompile(`(?i)file|path|page|include|inc$|^inc|template|tpl|doc|lang|locale|dir|folder|load|read|download|` +
		`view|show|theme|layout|module|style|image|img|src|resource|attachment|report|log`)
	// fileExtension ends a value naming a file (report.pdf, en.json).
	fileExtension = regexp.MustCompile(`(?i)\.[a-z0-9]{1,5}$`)
)

// validatedName names an input applications commonly check against a
// regular expression: addresses, numbers with a format, names and handles,
// free text searched or matched.
var validatedName = regexp.MustCompile(`(?i)mail|url|uri|link|site|homepage|web|phone|tel|mobile|fax|zip|postal|postcode|` +
	`date|time|^ip|addr|host|domain|user|login|name|slug|handle|nick|title|tag|colou?r|hex|uuid|guid|pattern|regex|` +
	`search|query|^q$|filter|keyword|code|isbn|iban|card|ssn|version|semver`)

// LooksValidated reports whether a point's value or name says an
// application likely checks it against a regular expression (an address,
// a formatted number, a name, a search): the inputs a ReDoS can reach.
func LooksValidated(p Point) bool {
	if strings.Contains(p.Value, "@") || strings.Contains(p.Value, "://") ||
		formattedNumber.MatchString(p.Value) || quotedValue.MatchString(p.Value) {
		return true
	}
	return validatedName.MatchString(p.Name)
}

var (
	// formattedNumber is digits with separators (555-0100, +1 (555)
	// 010-0100, 2024-01-31): a phone number, a date, a card, checked
	// against a pattern.
	formattedNumber = regexp.MustCompile(`^\+?\(?\d[\d().\s-]*[().\s-][\d().\s-]*\d$`)
	// quotedValue is a value in quotes, which a pattern parses.
	quotedValue = regexp.MustCompile(`^(?:"[^"]*"|'[^']*')$`)
)

// LooksLikePath reports whether a point's value is a file or a path (it
// holds a slash or a backslash, starts with a dot, or ends with a file's
// extension), or its name says it is one: the inputs a path traversal can
// reach.
func LooksLikePath(p Point) bool {
	v := p.Value
	if strings.ContainsAny(v, `/\`) || strings.HasPrefix(v, ".") || fileExtension.MatchString(v) {
		return true
	}
	return pathName.MatchString(p.Name)
}

// WinINI matches a section of C:\Windows\win.ini, as a file included,
// read, or embedded shows it: on a line of its own (after a line break, a
// tag, a quote, or an escaped "\n"), not inside a name such as a Rails
// form's file_push[files][].
var WinINI = regexp.MustCompile(`(?im)(?:^|[\r\n>"]|\\n)[ \t]*\[(?:fonts|extensions|mci extensions|files)\][ \t]*(?:$|[\r\n<"]|\\r|\\n)`)
