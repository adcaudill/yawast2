package passwordpolicy

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// rules is a fake form: what it requires, and a maxlength.
type rules struct {
	min, max   int
	need       string // "U", "D", "S", "L": types required
	anyOf      int    // at least this many of the four types
	notNumeric bool
	noSpace    bool
	asciiOnly  bool
	maxlength  int // the field cuts what is typed
}

func types(pw string) map[rune]bool {
	t := map[rune]bool{}
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			t['L'] = true
		case unicode.IsUpper(r):
			t['U'] = true
		case unicode.IsDigit(r):
			t['D'] = true
		case r != ' ':
			t['S'] = true
		}
	}
	return t
}

func (r rules) oracle(calls *int) oracle {
	return sequential(func(pw string) (verdict, bool) {
		*calls++
		kept := 0
		if r.maxlength > 0 && utf8.RuneCountInString(pw) > r.maxlength {
			pw = string([]rune(pw)[:r.maxlength])
			kept = r.maxlength
		}
		n := utf8.RuneCountInString(pw)
		t := types(pw)
		ok := n >= r.min && (r.max == 0 || n <= r.max)
		for _, c := range r.need {
			ok = ok && t[c]
		}
		if r.anyOf > 0 && len(t) < r.anyOf {
			ok = false
		}
		if r.notNumeric && strings.Trim(pw, "0123456789") == "" {
			ok = false
		}
		if r.noSpace && strings.Contains(pw, " ") {
			ok = false
		}
		if r.asciiOnly && utf8.RuneCountInString(pw) != len(pw) {
			ok = false
		}
		return verdict{accepted: ok, message: "refused", kept: kept}, true
	})
}

func TestDerive(t *testing.T) {
	tests := []struct {
		name string
		r    rules
		want string
	}{
		{"gitea complex", rules{min: 10, need: "LUDS"}, "required=[a lowercase letter an uppercase letter a digit a symbol] min=10"},
		{"keycloak strict", rules{min: 10, max: 20, need: "UDS"}, "required=[an uppercase letter a digit a symbol] min=10 max=20"},
		{"django", rules{min: 8, notNumeric: true}, "notNumeric min=8"},
		{"devise", rules{min: 6, max: 128}, "min=6"},
		{"no rules", rules{}, "min=4"},
		{"three of four", rules{min: 8, anyOf: 3}, "atLeast=3 min=8"},
		{"xenon join", rules{min: 8, need: "UD", maxlength: 16}, "required=[an uppercase letter a digit] min=8 truncated=16"},
		{"no spaces or Unicode", rules{min: 12, noSpace: true, asciiOnly: true}, "min=12 noSpaces noUnicode"},
		{"long minimum", rules{min: 20}, "min=20"},
	}
	for _, tt := range tests {
		calls := 0
		p, ok := derive(tt.r.oracle(&calls), 3)
		if !ok {
			t.Errorf("%s: not judged", tt.name)
			continue
		}
		var got []string
		if len(p.required) > 0 {
			got = append(got, fmt.Sprintf("required=%v", p.required))
		}
		if p.atLeast > 0 {
			got = append(got, fmt.Sprintf("atLeast=%d", p.atLeast))
		}
		if p.notNumeric {
			got = append(got, "notNumeric")
		}
		got = append(got, fmt.Sprintf("min=%d", p.minLen))
		if p.maxLen > 0 {
			got = append(got, fmt.Sprintf("max=%d", p.maxLen))
		}
		if p.truncated > 0 {
			got = append(got, fmt.Sprintf("truncated=%d", p.truncated))
		}
		if p.noSpaces {
			got = append(got, "noSpaces")
		}
		if p.noUnicode {
			got = append(got, "noUnicode")
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, s, tt.want)
		}
		if calls > 32 {
			t.Errorf("%s: %d tries", tt.name, calls)
		}
	}
	if _, ok := derive(sequential(func(string) (verdict, bool) { return verdict{}, true }), 3); ok {
		t.Error("a form refusing everything was judged")
	}
}

func TestNewLines(t *testing.T) {
	base := [][]string{{"Sign up", "Enter a valid email address.", "0ms"}, {"Sign up", "Enter a valid email address.", "1ms"}}
	after := []string{"Sign up", "Enter a valid email address.", "2ms", "This password is entirely numeric.", "Hello yw-user"}
	if got := newLines(after, base, "yw-user"); fmt.Sprint(got) != "[This password is entirely numeric.]" {
		t.Errorf("%v", got)
	}
}

func TestRole(t *testing.T) {
	pw := func(name, ac string) field { return field{Type: "password", Name: name, Autocomplete: ac} }
	tests := []struct {
		f    form
		page string
		want string
	}{
		{form{Fields: []field{{Type: "text", Name: "username"}, pw("password", "current-password")}}, "/login", ""},
		{form{Fields: []field{{Type: "email", Name: "email"}, pw("password", "new-password")}}, "/x", roleRegister},
		{form{Fields: []field{pw("password1", ""), pw("password2", "")}}, "/x", roleRegister},
		{form{Fields: []field{{Type: "text", Name: "user"}, pw("password", "")}, Text: "Create an account"}, "/x", roleRegister},
		{form{Fields: []field{pw("current", "current-password"), pw("new", "new-password"), pw("confirm", "new-password")}}, "/x", roleChange},
		{form{Fields: []field{pw("old_password", ""), pw("new_password", "")}}, "/x", roleChange},
		{form{Fields: []field{pw("password", "new-password"), pw("confirm", "new-password")}, Heading: "Reset your password"}, "/x", roleChange},
	}
	for i, tt := range tests {
		if got, _, _ := tt.f.role(tt.page); got != tt.want {
			t.Errorf("%d: %q, want %q", i, got, tt.want)
		}
	}
}
