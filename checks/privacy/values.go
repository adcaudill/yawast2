package privacy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/inject"
)

// A kind is a sort of data, and the rule its leak is reported under.
type kind struct {
	name string
	rule string
}

var (
	kindPassword = kind{"a password", ruleCredential}
	kindSession  = kind{"a session token", ruleCredential}
	kindURLToken = kind{"a token from the page's URL", ruleSecret}
	kindStorage  = kind{"a token from the browser's storage", ruleSecret}
	kindGovID    = kind{"a government ID number", ruleSensitive}
	kindCard     = kind{"a payment card number", ruleSensitive}
	kindBank     = kind{"a bank account number", ruleSensitive}
	kindHealth   = kind{"health information", ruleSensitive}
	kindEmail    = kind{"an email address", rulePII}
	kindPhone    = kind{"a phone number", rulePII}
	kindName     = kind{"a person's name", rulePII}
	kindAddress  = kind{"a postal address", rulePII}
	kindBirth    = kind{"a date of birth", rulePII}
	kindUsername = kind{"a username", rulePII}
	kindText     = kind{"text typed into a field", ""} // recorded, not reported: its meaning is unknown
)

// A value is something whose appearance in a request is a leak: a value
// yawast typed into a field, or one of the scan's real secrets.
type value struct {
	kind  kind
	field string // the input it was typed into, or where the secret came from
	text  string
	// real marks the scan's own secrets (the account's password, its
	// session, tokens the site issued): requests carrying them are held in
	// the browser, and they are redacted from evidence.
	real  bool
	forms []form
}

// A form is a way a value is written in a request.
type form struct {
	s      string
	hashed bool
	label  string
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func digits(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}

// newValue makes a value and the forms it is searched for in: as written,
// lowercased, URL- and JSON-escaped, and SHA-256 hashed (normalized as ad
// pixels and "enhanced conversions" normalize before hashing).
func newValue(k kind, field, text string, real bool) value {
	v := value{kind: k, field: field, text: text, real: real}
	add := func(s string, hashed bool, label string) {
		if len(s) < 6 {
			return
		}
		for _, f := range v.forms {
			if f.s == s {
				return
			}
		}
		v.forms = append(v.forms, form{s, hashed, label})
	}
	add(text, false, "as typed")
	add(strings.ToLower(text), false, "lowercased")
	add(url.QueryEscape(text), false, "URL-encoded")
	add(url.PathEscape(text), false, "URL-encoded")
	if j, err := json.Marshal(text); err == nil {
		add(strings.Trim(string(j), `"`), false, "JSON-escaped")
	}
	switch k {
	case kindPhone:
		d := digits(text)
		add(d, false, "digits")
		add("+1"+d, false, "E.164")
		add("1"+d, false, "digits")
		add(sha("1"+d), true, "SHA-256 of its digits")
		add(sha(d), true, "SHA-256 of its digits")
	case kindCard, kindGovID, kindBank:
		add(digits(text), false, "digits")
	case kindBirth:
		add(digits(text), false, "digits")
	}
	if !real {
		norm := strings.ToLower(strings.TrimSpace(text))
		add(sha(norm), true, "SHA-256")
		add(strings.ToUpper(sha(norm)), true, "SHA-256")
		if norm != text {
			add(sha(text), true, "SHA-256")
		}
	}
	return v
}

// letters is n random lowercase letters.
func letters(n int) string { return strings.ToLower(inject.Letters(n)) }

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func num(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + rand.IntN(10)) //nolint:gosec // a marker
	}
	return string(b)
}

// luhn completes a card number with its check digit.
func luhn(s string) string {
	sum := 0
	for i := range len(s) {
		d := int(s[len(s)-1-i] - '0')
		if i%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return s + string(rune('0'+(10-sum%10)%10))
}

// A field is an input on a page, as the page describes it.
type field struct {
	Index        int    `json:"i"`
	Tag          string `json:"tag"`
	Type         string `json:"type"`
	Name         string `json:"name"`
	ID           string `json:"id"`
	Autocomplete string `json:"autocomplete"`
	Label        string `json:"label"`
}

func (f field) describe() string {
	return strings.ToLower(strings.Join([]string{f.Name, f.ID, f.Autocomplete, f.Label}, " "))
}

// The fields' meanings, by their name, id, autocomplete hint, and label.
var (
	reCard     = regexp.MustCompile(`cc-number|card.?(?:number|no\b|num)|credit.?card|debit.?card|\bpan\b`)
	reCardSkip = regexp.MustCompile(`cc-csc|cvv|cvc|security.?code|cc-exp|expir`)
	reGovID    = regexp.MustCompile(`\bssn\b|social.?security|national.?(?:id|insurance)|passport|tax.?(?:id|number)|\btin\b|\bsin\b|\bnino\b|driver.?s?.?licen[cs]e|\bitin\b`)
	reBank     = regexp.MustCompile(`\biban\b|account.?number|acct.?(?:no|num)|routing|sort.?code|bank.?account`)
	reHealth   = regexp.MustCompile(`diagnos|medic|symptom|condition|allerg|prescri|patient|health|treatment|dosage|therapy|clinic|physician|doctor|insurance.?(?:member|id|number)|medical`)
	reEmail    = regexp.MustCompile(`e-?mail`)
	rePhone    = regexp.MustCompile(`\btel\b|phone|mobile|\bcell`)
	reBirth    = regexp.MustCompile(`bday|birth|\bdob\b`)
	reName     = regexp.MustCompile(`\bname\b|given|family|surname|full.?name|first.?name|last.?name|fname|lname|cc-name`)
	reNameSkip = regexp.MustCompile(`user.?name|login|company|org|business|file|nick`)
	reAddress  = regexp.MustCompile(`address|street|\bcity\b|town|postal|zip`)
	reUsername = regexp.MustCompile(`user.?name|\blogin\b|\buser\b|account.?id`)
	reSearch   = regexp.MustCompile(`^(?:q|s|query|search|keywords?|term)$`)
)

// plant chooses what to type into a field, and the value it makes: ok is
// false for fields left alone.
func plant(f field) (string, value, bool) {
	d := f.describe()
	t := strings.ToLower(f.Type)
	name := f.Name
	if name == "" {
		name = f.ID
	}
	mk := func(k kind, text string) (string, value, bool) { return text, newValue(k, name, text, false), true }
	switch {
	case t == "password" || strings.Contains(f.Autocomplete, "password"):
		return mk(kindPassword, "Yw"+capital(letters(9))+"!7")
	case t == "hidden" || t == "submit" || t == "button" || t == "checkbox" || t == "radio" || t == "file" || t == "image" ||
		t == "reset" || t == "range" || t == "color" || f.Tag == "select" || reCardSkip.MatchString(d):
		return "", value{}, false
	case reCard.MatchString(d):
		return mk(kindCard, luhn("400000"+num(9)))
	case reGovID.MatchString(d):
		return mk(kindGovID, "900-00-"+num(4))
	case reBank.MatchString(d):
		return mk(kindBank, "9"+num(11))
	case t == "email" || reEmail.MatchString(d):
		return mk(kindEmail, "yw"+letters(10)+"@example.com")
	case t == "tel" || rePhone.MatchString(d):
		return mk(kindPhone, "(202) 555-0"+num(3))
	case reBirth.MatchString(d):
		if t == "date" {
			return mk(kindBirth, fmt.Sprintf("190%d-0%d-1%d", 1+rand.IntN(9), 1+rand.IntN(9), rand.IntN(10))) //nolint:gosec // a marker
		}
		return mk(kindBirth, fmt.Sprintf("0%d/1%d/190%d", 1+rand.IntN(9), rand.IntN(10), 1+rand.IntN(9))) //nolint:gosec // a marker
	case t == "date" || t == "time" || t == "datetime-local" || t == "month" || t == "week" || t == "number":
		return "", value{}, false
	case reHealth.MatchString(d):
		return mk(kindHealth, "ywmed"+letters(9))
	case reUsername.MatchString(d) || strings.Contains(f.Autocomplete, "username"):
		return mk(kindUsername, "yw"+letters(10))
	case reName.MatchString(d) && !reNameSkip.MatchString(d):
		return mk(kindName, "Yw"+letters(8))
	case reAddress.MatchString(d):
		return mk(kindAddress, "1 Yw"+letters(8)+" Street")
	case t == "search" || reSearch.MatchString(strings.ToLower(f.Name)):
		return "", value{}, false // search terms are sent to analytics on purpose
	}
	return mk(kindText, "yw"+letters(12))
}

// Real secrets' shapes.
var (
	jwtShape     = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$`)
	secretParam  = regexp.MustCompile(`(?i)token|secret|key|code|reset|invite|session|sess|sid|auth|sig|jwt|otp|password|passwd|pwd|magic|nonce|ticket`)
	sessionNames = regexp.MustCompile(`(?i)sess|\bsid\b|token|auth|jwt|login|remember|identity|access|refresh|connect\.sid|jsessionid|phpsessid|asp\.net`)
)

// entropic reports whether s looks random: long, with letters and digits.
func entropic(s string) bool {
	if len(s) < 16 {
		return false
	}
	var lower, upper, digit bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		}
	}
	return digit && (lower || upper)
}

// urlTokens are the secrets in a page's URL: values of parameters named
// like one, or random-looking values.
func urlTokens(u *url.URL) []value {
	var out []value
	for k, vs := range u.Query() {
		for _, v := range vs {
			if len(v) >= 8 && (secretParam.MatchString(k) && len(v) >= 12 || entropic(v)) {
				out = append(out, newValue(kindURLToken, "URL parameter "+k, v, true))
			}
		}
	}
	return out
}
