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

// An oracle tries passwords, as many at once as it can, and gives a verdict
// for each. ok is false when an attempt said nothing (the page failed to
// load, or the password never reached the judge).
type oracle func(pws []string) []answer

// An answer is a verdict, or nothing to go on.
type answer struct {
	v  verdict
	ok bool
}

// sequential is an oracle trying one password at a time with try.
func sequential(try func(pw string) (verdict, bool)) oracle {
	return func(pws []string) []answer {
		out := make([]answer, len(pws))
		for i, pw := range pws {
			out[i].v, out[i].ok = try(pw)
		}
		return out
	}
}

// boundary finds the smallest n in (lo, hi] for which past(n) holds, given
// that it doesn't at lo and does at hi, trying up to k lengths a round (in
// one batch). belowN is the largest length tried that it doesn't hold for;
// ok is false when an attempt said nothing.
func boundary(lo, hi, k int, try func(ns []int) []answer, past func(answer) bool) (n, belowN int, ok bool) {
	belowN = lo
	for hi-lo > 1 {
		var ns []int
		for i := 1; i <= k; i++ {
			m := lo + (hi-lo)*i/(k+1)
			if m > lo && m < hi && (len(ns) == 0 || ns[len(ns)-1] != m) {
				ns = append(ns, m)
			}
		}
		if len(ns) == 0 {
			break
		}
		as := try(ns)
		newLo, newHi := lo, hi
		for i, a := range as {
			if !a.ok {
				return hi, belowN, false
			}
			if past(a) {
				newHi = min(newHi, ns[i])
			} else if ns[i] > newLo {
				newLo, belowN = ns[i], ns[i]
			}
		}
		lo, hi = newLo, newHi
	}
	return hi, belowN, true
}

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
	// common is a very common password the form took, one that fits its
	// rules (no blocklist); commonTried, whether any was tried.
	common      string
	commonTried bool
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
	ruleCommon      = "auth.password-policy.common"
)

// commonPasswords are among the most used passwords in public lists of
// breached ones (NCSC's top 100,000, SecLists' and NordPass's), from short
// to long, plain to "complex": derive tries the first two that fit a
// form's rules, so a form with any rules gets ones it would take but a
// blocklist wouldn't.
var commonPasswords = []string{
	"password", "12345678", "123456789", "qwerty123", "password1", "1234567890", "iloveyou",
	"Password1", "Password123", "Qwerty123", "Welcome1",
	"Password1!", "P@ssw0rd", "Passw0rd!", "Password123!", "Welcome1!", "Qwerty123!", "Admin@123", "P@ssw0rd123",
	"passwordpassword", "1234567890123456", "qwertyuiopasdfgh", "Password1234567!", "P@ssw0rd12345678",
}

// fits reports a password the policy's rules take.
func (p *policy) fits(pw string) bool {
	minLen := p.minLen
	if minLen == 0 {
		minLen = 8
	}
	if len(pw) < minLen || (p.maxLen > 0 && len(pw) > p.maxLen) || (p.truncated > 0 && len(pw) > p.truncated) {
		return false
	}
	has := map[string]bool{}
	for _, r := range pw {
		switch {
		case r >= 'a' && r <= 'z':
			has[clsLower.name] = true
		case r >= 'A' && r <= 'Z':
			has[clsUpper.name] = true
		case r >= '0' && r <= '9':
			has[clsDigit.name] = true
		case r == ' ':
			if p.noSpaces {
				return false
			}
		default:
			has[clsSymbol.name] = true
		}
	}
	for _, need := range p.required {
		if !has[need] {
			return false
		}
	}
	if len(has) < p.atLeast || (p.notNumeric && len(has) == 1 && has[clsDigit.name]) {
		return false
	}
	return true
}

// derive works out a form's rules from what it takes: first a length it
// takes for a password of every type (16, then others, twice: if none, the
// form can't be judged: another field refused it, or a CAPTCHA), then the
// shortest and longest it takes, then, at a length between them, the
// character types it requires, and spaces and Unicode. Tries that don't
// depend on each other go to the oracle together, and a length is searched
// for k lengths a round.
func derive(try oracle, k int) (policy, bool) {
	var p policy
	k = max(1, k)
	lengths := func(ns []int) ([]string, []answer) {
		pws := make([]string, len(ns))
		for i, n := range ns {
			pws[i] = strong(n)
		}
		return pws, try(pws)
	}

	// A length it takes (twice).
	base := 0
	for _, n := range []int{16, 12, 20, 24, 10, 32, 8} {
		_, as := lengths([]int{n, n})
		if as[0].ok && as[0].v.accepted && as[1].ok && as[1].v.accepted {
			base = n
			break
		}
	}
	if base == 0 {
		return p, false
	}

	// The shortest and the longest taken, together: 4, 8, and 15 for the
	// minimum, and 64 for the maximum.
	var probe []int
	for _, n := range []int{4, 8, 15} {
		if n < base {
			probe = append(probe, n)
		}
	}
	probe = append(probe, 64)
	pws, as := lengths(probe)
	long, longA := pws[len(pws)-1], as[len(as)-1]
	pws, as = pws[:len(pws)-1], as[:len(as)-1]

	// Minimum.
	tried := map[int]string{} // length -> the password tried
	answers := map[int]answer{}
	for i, n := range probe[:len(probe)-1] {
		tried[n], answers[n] = pws[i], as[i]
	}
	lenTry := func(ns []int) []answer {
		ps, as := lengths(ns)
		for i, n := range ns {
			tried[n], answers[n] = ps[i], as[i]
		}
		return as
	}
	lo, hi := 3, base // lo refused (or below the shortest tried); hi taken
	for n, a := range answers {
		switch {
		case !a.ok:
		case a.v.accepted:
			hi = min(hi, n)
		}
	}
	for n, a := range answers {
		if a.ok && !a.v.accepted && n < hi && n > lo {
			lo = n
		}
	}
	if hi == 4 {
		p.minLen = 4
	} else if n, belowN, ok := boundary(lo, hi, k, lenTry, func(a answer) bool { return a.v.accepted }); ok {
		p.minLen = n
		if belowN < 4 { // nothing shorter was tried: try one under the minimum
			lenTry([]int{n - 1})
			belowN = n - 1
		}
		p.note(ruleMinLength, tried[belowN], answers[belowN].v)
	}

	// Maximum: 64 characters, then the longest taken.
	switch {
	case longA.ok && longA.v.kept > 0 && longA.v.kept < 64: // cut short as typed, taken or not
		p.truncated = longA.v.kept
		p.note(ruleMaxLength, long, longA.v)
	case longA.ok && !longA.v.accepted:
		p.note(ruleMaxLength, long, longA.v)
		if n, _, ok := boundary(base, 64, k, lenTry, func(a answer) bool { return !a.v.accepted }); ok {
			p.maxLen = n - 1
		}
	}

	// The length the rest is tried at.
	n := max(20, p.minLen)
	for _, limit := range []int{p.maxLen, p.truncated} {
		if limit > 0 {
			n = min(n, limit)
		}
	}

	// Composition, spaces, and Unicode, together: lowercase letters alone,
	// with each combination of the other types short of all three, without
	// lowercase, digits alone, a space, and a non-ASCII letter.
	all := []class{clsUpper, clsDigit, clsSymbol}
	var subsets [][]class
	for mask := 1; mask < 7; mask++ {
		var with []class
		for i, c := range all {
			if mask&(1<<i) != 0 {
				with = append(with, c)
			}
		}
		subsets = append(subsets, with)
	}
	lower := pick(lowerChars, n)
	digits := pick(digitChars, n)
	tries := []string{lower, digits, build(n, true, clsUpper, clsDigit, clsSymbol)}
	for _, with := range subsets {
		tries = append(tries, build(n, false, with...))
	}
	var spaced, unicoded string
	if n >= 8 {
		sp := []byte(strong(n))
		sp[n/2] = ' '
		u := []rune(strong(n))
		u[n/2] = 'é'
		spaced, unicoded = string(sp), string(u)
		tries = append(tries, spaced, unicoded)
	}
	as = try(tries)
	got := func(i int) (verdict, bool, bool) { return as[i].v, as[i].v.accepted, as[i].ok }

	if v, yes, ok := got(0); ok && !yes {
		p.note(ruleComposition, lower, v)
		accepted := [][]class{all}
		for i, with := range subsets {
			if _, y, ok := got(3 + i); ok && y {
				accepted = append(accepted, with)
			}
		}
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
		if _, y, ok := got(2); ok && !y {
			p.required = append([]string{clsLower.name}, p.required...)
		}
		if len(p.required) == 0 {
			fewest := 4
			for _, t := range accepted {
				fewest = min(fewest, len(t)+1)
			}
			p.atLeast = fewest
		}
	} else if ok && yes {
		if v, y, ok := got(1); ok && !y {
			p.notNumeric = true
			p.note(ruleComposition, digits, v)
		}
	}
	if spaced != "" {
		i := len(tries) - 2
		if v, y, ok := got(i); ok && !y {
			p.noSpaces = true
			p.note(ruleCharacters, spaced, v)
		}
		if v, y, ok := got(i + 1); ok && !y {
			p.noUnicode = true
			p.note(ruleCharacters+"/unicode", unicoded, v)
		}
	}

	// Common passwords that fit the rules: a blocklist refuses them.
	var common []string
	for _, pw := range commonPasswords {
		if len(common) < 2 && p.fits(pw) {
			common = append(common, pw)
		}
	}
	if len(common) > 0 {
		p.commonTried = true
		for i, a := range try(common) {
			if a.ok && a.v.accepted {
				p.common = common[i]
				break
			}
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
