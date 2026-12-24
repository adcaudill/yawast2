package fieldrule

import (
	"encoding/json"
	"slices"
	"testing"
)

func attrs(kv ...string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == k {
				return kv[i+1], true
			}
		}
		return "", false
	}
}

func TestFit(t *testing.T) {
	for _, c := range []struct {
		name, typ, guess, want string // want "" for any valid value but the guess
		attrs                  []string
	}{
		{name: "no rule", typ: "text", guess: "yawast", want: "yawast"},
		{name: "guess in range", typ: "number", guess: "1", want: "1", attrs: []string{"min", "0", "max", "9"}},
		{name: "minimum", typ: "number", guess: "1", want: "18", attrs: []string{"min", "18", "max", "120"}},
		{name: "negative maximum", typ: "number", guess: "1", want: "-5", attrs: []string{"max", "-5"}},
		{name: "step", typ: "number", guess: "1", want: "5", attrs: []string{"min", "5", "step", "5"}},
		{name: "any step", typ: "number", guess: "1", want: "1", attrs: []string{"min", "0.5", "step", "any"}},
		{name: "date", typ: "date", guess: "2026-01-15", want: "2030-06-01", attrs: []string{"min", "2030-06-01"}},
		{name: "time", typ: "time", guess: "yawast", want: "10:00"},
		{name: "month", typ: "month", guess: "yawast", want: "2026-01"},
		{name: "minimum length", typ: "text", guess: "yawast", want: "yawastaaaa", attrs: []string{"minlength", "10"}},
		{name: "maximum length", typ: "text", guess: "yawast", want: "ya", attrs: []string{"maxlength", "2"}},
		{name: "email length", typ: "email", guess: "yawast@example.com", want: "y@b.co", attrs: []string{"maxlength", "8"}},
		{name: "zip", typ: "text", guess: "yawast", want: "12345", attrs: []string{"pattern", `[0-9]{5}`}},
		{name: "sku", typ: "text", guess: "yawast", attrs: []string{"pattern", `[A-Z]{3}-\d{4}`}},
		{name: "alternatives", typ: "text", guess: "yawast", attrs: []string{"pattern", `(?:SN|PN):\w{12,14}#`}},
		{name: "unicode", typ: "text", guess: "", attrs: []string{"pattern", `\u0041\d{2}`}},
		{name: "literal", typ: "text", guess: "yawast", attrs: []string{"data-parsley-pattern", `/^\d{3}$/`}},
		{name: "ASP.NET range", typ: "text", guess: "yawast", want: "10", attrs: []string{"data-val-number", "x", "data-val-range-min", "10", "data-val-range-max", "20"}},
		{name: "ASP.NET regex", typ: "text", guess: "yawast", attrs: []string{"data-val-regex-pattern", `^[A-Z]\d{7}$`}},
		{name: "Parsley length", typ: "text", guess: "yawast", want: "yawastaa", attrs: []string{"data-parsley-length", "[8, 10]"}},
	} {
		r := FromAttrs(c.typ, attrs(c.attrs...))
		got := r.Fit(c.guess)
		if c.want != "" && got != c.want || !r.Valid(got) || c.want == "" && got == c.guess {
			t.Errorf("%s: Fit(%q) = %q, want %q (rule %+v)", c.name, c.guess, got, c.want, r)
		}
	}
	if got := (Rule{Options: []string{"", "red", "blue"}}).Fit(""); got != "red" {
		t.Errorf("options: %q", got)
	}
	// Nothing fits: the guess stands (a pattern Go can't read, a dead one).
	if got := (Rule{Pattern: `[^\s\S]`}).Fit("yawast"); got != "yawast" {
		t.Errorf("impossible pattern: %q", got)
	}
	if got := (Rule{Pattern: `(?=.*\d).{8,}`, MinLen: 8}).Fit("yawast"); got == "" {
		t.Error("lookahead: no value")
	}
}

func TestBreaks(t *testing.T) {
	kinds := func(r Rule, valid string) map[string]string {
		m := map[string]string{}
		for _, b := range r.Breaks(valid) {
			if r.Valid(b.Value) {
				t.Errorf("%+v: %q is valid", r, b.Value)
			}
			m[b.Kind] = b.Value
		}
		return m
	}
	num := FromAttrs("number", attrs("min", "1", "max", "10"))
	if m := kinds(num, "1"); m[BelowMin] != "-1" || m[AboveMax] != "11" {
		t.Errorf("number: %v", m)
	}
	if m := kinds(FromAttrs("number", attrs("min", "18")), "18"); m[BelowMin] != "17" {
		t.Errorf("age: %v", m)
	}
	if m := kinds(FromAttrs("number", attrs("min", "0", "step", "0.01")), "1"); m[BelowMin] != "-0.01" {
		t.Errorf("price: %v", m)
	}
	if m := kinds(FromAttrs("date", attrs("min", "2030-01-01", "max", "2030-12-31")), "2030-01-01"); m[BelowMin] != "2029-12-31" || m[AboveMax] != "2031-01-01" {
		t.Errorf("date: %v", m)
	}
	if m := kinds(Rule{MaxLen: 8}, "yawast"); m[TooLong] != "yawastxxx" {
		t.Errorf("length: %v", m)
	}
	// Each breaks one limit: the pattern bounds the length here, so a
	// longer value would break both.
	if m := kinds(Rule{MaxLen: 5, Pattern: `\d{5}`}, "12345"); m[TooLong] != "" {
		t.Errorf("pattern and length: %v", m)
	}
	if m := kinds(Rule{Pattern: `[a-z]+`}, "yawast"); m[Format] != "yawast~" {
		t.Errorf("format: %v", m)
	}
	if m := kinds(Rule{Options: []string{"", "red", "blue"}}, "red"); m[Choice] != "ywother" {
		t.Errorf("choice: %v", m)
	}
	if m := kinds(Rule{Options: []string{"1", "2", "3"}}, "1"); m[Choice] != "10" {
		t.Errorf("numbered choice: %v", m)
	}
	if b := (Rule{MaxLen: 65535}).Breaks("yawast"); len(b) > 0 {
		t.Error("a very long value would be sent")
	}
	if b := (Rule{Type: "email", Required: true}).Breaks("a@b.co"); len(b) > 0 {
		t.Errorf("no limits: %v", b)
	}
}

func TestFromSchema(t *testing.T) {
	read := func(s string) Rule {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return FromSchema(m)
	}
	if v := read(`{"type":"integer","minimum":100,"maximum":200}`).Fit("1"); v != "100" {
		t.Error(v)
	}
	for _, s := range []string{`{"type":"integer","minimum":0,"exclusiveMinimum":true}`, `{"type":["integer","null"],"exclusiveMinimum":0}`} {
		if r := read(s); r.Min == nil || *r.Min != 1 {
			t.Errorf("%s: %+v", s, r)
		}
	}
	if v := read(`{"type":"integer","multipleOf":50,"minimum":50}`).Fit("1"); v != "50" {
		t.Error(v)
	}
	if v := read(`{"type":"string","pattern":"^[A-Z]{2}\\d{6}$"}`).Fit("test"); v == "test" {
		t.Error(v)
	}
	// A schema's pattern matches anywhere in the value.
	if v := read(`{"type":"string","pattern":"es"}`).Fit("test"); v != "test" {
		t.Error(v)
	}
	if r := read(`{"type":"string","enum":["a","b"]}`); !slices.Equal(r.Options, []string{"a", "b"}) {
		t.Error(r)
	}
}
