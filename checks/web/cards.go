package web

import (
	"regexp"
	"strings"
)

const ruleCardNumber = "http.content.card-number"

// cardCandidate finds 15- and 16-digit numbers, plain or in the usual
// groups (4-4-4-4, and 4-6-5 for American Express), with what comes before
// them: they must not be part of a longer number or word.
var cardCandidate = regexp.MustCompile(`(?:^|[^0-9A-Za-z_.])(\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}|\d{4}[ -]?\d{6}[ -]?\d{5})`)

// testCards are numbers payment providers publish for testing (Stripe,
// Braintree, Adyen, PayPal): checkout pages and their documentation are
// full of them.
var testCards = map[string]bool{
	"4111111111111111": true, "4242424242424242": true, "4012888888881881": true, "4000056655665556": true,
	"4000000000000002": true, "4000000000009995": true, "4000000000000077": true, "4000002500003155": true,
	"4917610000000000": true, "4988438843884305": true, "4462030000000000": true, "4012000033330026": true,
	"5555555555554444": true, "5105105105105100": true, "2223003122003222": true, "5200828282828210": true,
	"5454545454545454": true, "2223000048400011": true, "5101180000000007": true,
	"378282246310005": true, "371449635398431": true, "378734493671000": true, "370000000000002": true,
	"6011111111111117": true, "6011000990139424": true, "6011601160116611": true,
	"3530111333300000": true, "3566002020360505": true, "3566111111111113": true,
	"6200000000000005": true, "6205500000000000": true,
}

// cardIssuer names the issuer a card number's prefix and length belong to,
// "" for none: about one random number in ten passes the Luhn check, far
// fewer start the way a real card does too.
func cardIssuer(d string) string {
	p := func(n int) int { // the first n digits as a number
		v := 0
		for _, c := range d[:n] {
			v = v*10 + int(c-'0')
		}
		return v
	}
	if len(d) == 15 {
		if p(2) == 34 || p(2) == 37 {
			return "American Express"
		}
		return ""
	}
	switch {
	case d[0] == '4':
		return "Visa"
	case p(2) >= 51 && p(2) <= 55, p(4) >= 2221 && p(4) <= 2720:
		return "Mastercard"
	case p(4) == 6011, p(2) == 65, p(3) >= 644 && p(3) <= 649, p(6) >= 622126 && p(6) <= 622925:
		return "Discover"
	case p(4) >= 3528 && p(4) <= 3589:
		return "JCB"
	case p(2) == 62:
		return "UnionPay"
	}
	return ""
}

// cardHit is a card number found in a page: as written (separators
// included), masked, and its issuer.
type cardHit struct{ written, masked, issuer string }

// cardNumbers finds the card numbers in text that pass the Luhn check and
// start as a real card of their length does, leaving out providers' test
// numbers and placeholders: three digits or fewer repeated, or a run of
// seven of one digit (4340000000000001).
func cardNumbers(text string) []cardHit {
	var out []cardHit
	seen := map[string]bool{}
	for _, m := range cardCandidate.FindAllStringSubmatchIndex(text, -1) {
		written := text[m[2]:m[3]]
		// Nor followed by more of a number or word.
		if m[3] < len(text) {
			c := text[m[3]]
			if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' ||
				(c == '.' && m[3]+1 < len(text) && text[m[3]+1] >= '0' && text[m[3]+1] <= '9') {
				continue
			}
		}
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, written)
		// Separators, where there are any, are the same one between every
		// group (4-4-4-4, 4-6-5), never between some (51992724-28736180).
		sep := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return -1
			}
			return r
		}, written)
		groups := 4
		if len(digits) == 15 {
			groups = 3
		}
		if sep != "" && (len(sep) != groups-1 || strings.Count(sep, sep[:1]) != len(sep)) {
			continue
		}
		distinct := map[rune]bool{}
		for _, r := range digits {
			distinct[r] = true
		}
		issuer := cardIssuer(digits)
		if issuer == "" || !luhn(digits) || testCards[digits] || len(distinct) <= 3 || longRun(digits, 7) || seen[digits] {
			continue
		}
		seen[digits] = true
		out = append(out, cardHit{written: written, masked: strings.Repeat("*", len(digits)-4) + digits[len(digits)-4:], issuer: issuer})
	}
	return out
}

// longRun reports a run of n or more of the same digit in d.
func longRun(d string, n int) bool {
	run := 1
	for i := 1; i < len(d); i++ {
		if d[i] == d[i-1] {
			if run++; run >= n {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}
