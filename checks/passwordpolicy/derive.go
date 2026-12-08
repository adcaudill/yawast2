package passwordpolicy

import (
	"math/rand/v2"
	"strings"
)

// A verdict is what a form did with a password: took it (the page
// submitted it, or the server didn't object), or refused it, with the
// message it gave.
type verdict struct {
	accepted bool
	message  string
	// typed is how many characters the field kept (a maxlength truncates
	// what is typed): 0 when all were.
	kept int
}

// An oracle tries a password. ok is false when the attempt said nothing
// (the page failed to load, or the password never reached the judge).
type oracle func(pw string) (v verdict, ok bool)

// Character types.
const (
	lowerChars  = "abcdefghijkmnopqrstuvwxyz"
	upperChars  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digitChars  = "23456789"
	symbolChars = "#%*+-!"
)

func pick(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[rand.IntN(len(set))] //nolint:gosec // a test password
	}
	return string(b)
}

// A class is a character type, and one of its characters.
type class struct {
	name string
	set  string
}

var (
	clsUpper  = class{"an uppercase letter", upperChars}
	clsDigit  = class{"a digit", digitChars}
	clsSymbol = class{"a symbol", symbolChars}
	clsLower  = class{"a lowercase letter", lowerChars}
)

// build is n characters: lowercase letters (unless noLower), with one of
// each class spread through them.
func build(n int, noLower bool, classes ...class) string {
	base := lowerChars
	if noLower {
		base = upperChars + digitChars
	}
	b := []byte(pick(base, n))
	for i, c := range classes {
		pos := (i*n/max(1, len(classes)) + 1) % n
		b[pos] = c.set[rand.IntN(len(c.set))] //nolint:gosec // a test password
	}
	return string(b)
}

// strong is n characters of every type, the types first (so a field that
// cuts it short keeps them): any composition rule takes it.
func strong(n int) string {
	b := []byte(pick(lowerChars, n))
	for i, set := range []string{upperChars, digitChars, symbolChars} {
		if i+1 < n {
			b[i+1] = set[rand.IntN(len(set))] //nolint:gosec // a test password
		}
	}
	return string(b)
}

// A policy is the rules a form showed, each with the password it refused
// and the message it gave.
type policy struct {
	// Composition: the types required, or how many types.
	required   []string
	atLeast    int
	notNumeric bool
	minLen     int // the shortest length taken (4: four or fewer)
	maxLen     int // the longest length taken, under 64 (0: 64 or more)
	truncated  int // the field keeps only this many characters (maxlength)
	noSpaces   bool
	noUnicode  bool
	// Evidence, by rule: what was refused, and the message.
	refused  map[string]string
	messages map[string]string
}

func (p *policy) note(rule, pw string, v verdict) {
	if p.refused == nil {
		p.refused, p.messages = map[string]string{}, map[string]string{}
	}
	if _, ok := p.refused[rule]; !ok {
		p.refused[rule] = pw
		if v.message != "" {
			p.messages[rule] = v.message
		}
	}
}

// Rule names, for derive's evidence.
const (
	ruleComposition = "auth.password-policy.composition"
	ruleMinLength   = "auth.password-policy.min-length"
	ruleMaxLength   = "auth.password-policy.max-length"
	ruleCharacters  = "auth.password-policy.characters"
)

// derive works out a form's rules from what it takes: first a length it
// takes for a password of every type (16, then others, twice: if none, the
// form can't be judged: another field refused it, or a CAPTCHA), then the
// shortest and longest it takes, then, at a length between them, the
// character types it requires, and spaces and Unicode.
func derive(try oracle) (policy, bool) {
	var p policy
	takes := func(pw string) (verdict, bool, bool) {
		v, ok := try(pw)
		return v, v.accepted, ok
	}
	taken := func(n int) (string, verdict, bool, bool) {
		pw := strong(n)
		v, y, ok := takes(pw)
		return pw, v, y, ok
	}

	// A length it takes.
	base := 0
	for _, n := range []int{16, 12, 20, 24, 10, 32, 8} {
		if _, _, y, ok := taken(n); ok && y {
			if _, _, y2, ok2 := taken(n); ok2 && y2 {
				base = n
				break
			}
		}
	}
	if base == 0 {
		return p, false
	}

	// Minimum length: the shortest taken, from 4.
	if _, _, y, ok := taken(4); ok && y {
		p.minLen = 4
	} else {
		lo, hi := 4, base // lo refused; hi taken
		loPW, loV := "", verdict{}
		for _, n := range []int{8, 15} {
			if n >= hi {
				break
			}
			pw, v, y, ok := taken(n)
			if !ok {
				break
			}
			if y {
				hi = n
				break
			}
			lo, loPW, loV = n, pw, v
		}
		for hi-lo > 1 {
			mid := (lo + hi) / 2
			pw, v, y, ok := taken(mid)
			if !ok {
				break
			}
			if y {
				hi = mid
			} else {
				lo, loPW, loV = mid, pw, v
			}
		}
		p.minLen = hi
		if loPW == "" {
			loPW, loV, _, _ = taken(lo)
		}
		p.note(ruleMinLength, loPW, loV)
	}

	// Maximum length: 64 characters, then the longest taken.
	long := strong(64)
	v, yes, ok := takes(long)
	switch {
	case ok && v.kept > 0 && v.kept < 64: // cut short as typed, taken or not
		p.truncated = v.kept
		p.note(ruleMaxLength, long, v)
	case ok && !yes:
		p.note(ruleMaxLength, long, v)
		lo, hi := base, 64 // lo taken; hi refused
		for hi-lo > 1 {
			mid := (lo + hi) / 2
			_, _, y, ok := taken(mid)
			if !ok {
				break
			}
			if y {
				lo = mid
			} else {
				hi = mid
			}
		}
		p.maxLen = lo
	}

	// The length the rest is tried at.
	n := max(20, p.minLen)
	for _, limit := range []int{p.maxLen, p.truncated} {
		if limit > 0 {
			n = min(n, limit)
		}
	}

	// Composition: lowercase letters only, then with each other type.
	lower := pick(lowerChars, n)
	v, yes, ok = takes(lower)
	switch {
	case ok && !yes:
		p.note(ruleComposition, lower, v)
		all := []class{clsUpper, clsDigit, clsSymbol}
		var accepted [][]class
		for mask := 1; mask < 7; mask++ { // the subsets short of all three
			var with []class
			for i, c := range all {
				if mask&(1<<i) != 0 {
					with = append(with, c)
				}
			}
			if _, y, ok := takes(build(n, false, with...)); ok && y {
				accepted = append(accepted, with)
			}
		}
		accepted = append(accepted, all)
		for _, c := range all {
			inAll := true
			for _, t := range accepted {
				if !containsClass(t, c) {
					inAll = false
				}
			}
			if inAll {
				p.required = append(p.required, c.name)
			}
		}
		if _, y, ok := takes(build(n, true, clsUpper, clsDigit, clsSymbol)); ok && !y {
			p.required = append([]string{clsLower.name}, p.required...)
		}
		if len(p.required) == 0 {
			fewest := 4
			for _, t := range accepted {
				fewest = min(fewest, len(t)+1)
			}
			p.atLeast = fewest
		}
	case ok && yes:
		digits := pick(digitChars, n)
		if v, y, ok := takes(digits); ok && !y {
			p.notNumeric = true
			p.note(ruleComposition, digits, v)
		}
	}

	// Spaces and Unicode.
	if n >= 8 {
		sp := []byte(strong(n))
		sp[n/2] = ' '
		if v, y, ok := takes(string(sp)); ok && !y {
			p.noSpaces = true
			p.note(ruleCharacters, string(sp), v)
		}
		u := []rune(strong(n))
		u[n/2] = 'é'
		if v, y, ok := takes(string(u)); ok && !y {
			p.noUnicode = true
			p.note(ruleCharacters+"/unicode", string(u), v)
		}
	}
	return p, true
}

func containsClass(cs []class, c class) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

// describe says what a password is made of, for evidence.
func describe(pw string) string {
	var types []string
	has := func(set string) bool { return strings.ContainsAny(pw, set) }
	if has(lowerChars) {
		types = append(types, "lowercase letters")
	}
	if has(upperChars) {
		types = append(types, "uppercase letters")
	}
	if has(digitChars) {
		types = append(types, "digits")
	}
	if has(symbolChars) {
		types = append(types, "symbols")
	}
	if strings.Contains(pw, " ") {
		types = append(types, "a space")
	}
	if strings.ContainsRune(pw, 'é') {
		types = append(types, "a non-ASCII letter (é)")
	}
	return strings.Join(types, ", ") + " (" + itoa(len([]rune(pw))) + " characters)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
