package inject

import (
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// Fill gives a form's fields values, as a person would: their own, or a
// plausible one for empty visible fields, and the first named submit
// button whose label isn't destructive, as pressing it sends (servers
// often act only when it's there: DVWA's isset($_POST['Upload'])); DVWA's
// guestbook has Sign Guestbook and Clear Guestbook. Other buttons and
// file inputs are left out.
func Fill(fields []htmlx.Field) url.Values {
	v := url.Values{}
	pressed := false
	for _, f := range fields {
		if f.Name == "" || v.Has(f.Name) {
			continue
		}
		switch f.Type {
		case "submit":
			if !pressed && !HazardOf(http.MethodPost, nil, Signals{Labels: []string{f.Value, f.Name}}).Found() {
				pressed = true
				v.Set(f.Name, f.Value)
			}
			continue
		case "button", "reset", "image", "file":
			continue
		}
		value := f.Value
		if value == "" && f.Type != "hidden" {
			value = PlausibleValue(f)
		}
		v.Set(f.Name, value)
	}
	return v
}

// FillForm is Fill for a whole form: one that edits a record is sent with
// the record's own values, its empty fields and unticked boxes as they are,
// since nothing puts them back (NetBox's preferences, left in Danish).
func FillForm(f htmlx.Form) url.Values {
	if editForm(f) {
		return AsShown(f, true)
	}
	return Fill(f.Fields)
}

// PlausibleValue is a value for an empty field: PlausibleFor's, changed to
// fit what the page says the field takes (its range, length, pattern, and
// choices), so that the form isn't refused before the code under test
// sees it.
func PlausibleValue(f htmlx.Field) string {
	if f.Type == "select" {
		return f.Rule.Fit("")
	}
	return f.Rule.Fit(PlausibleFor(f.Name, f.Type, "yawast"))
}

// numericName and the others recognize fields by name whose type doesn't say
// what they take (a text input named age, validated as a number: Struts'
// showcase, S2-048).
var (
	numericName = regexp.MustCompile(`(?i)(?:^|[_\-.\[])(?:age|qty|quantity|count|amount|number|num|year|price|total|size|zip|postcode|postal_?code|pin)(?:$|[_\-.\]])`)
	emailName   = regexp.MustCompile(`(?i)e-?mail`)
	phoneName   = regexp.MustCompile(`(?i)phone|mobile|tel(?:$|[_\-.\]])`)
)

// NumericName reports a field named for a number (age, qty, price).
func NumericName(name string) bool { return numericName.MatchString(name) }

// PlausibleFor is Plausible, with the field's name read too where its type
// is plain text.
func PlausibleFor(name, typ, text string) string {
	if typ == "" || typ == "text" || typ == "textarea" {
		switch {
		case emailName.MatchString(name):
			return text + "@example.com"
		case phoneName.MatchString(name):
			return "5555550100"
		case numericName.MatchString(name):
			return "1"
		}
	}
	return Plausible(typ, text)
}

// Plausible is a value a field of type typ accepts, holding text (a marker,
// or a word) where its format allows.
func Plausible(typ, text string) string {
	switch typ {
	case "email":
		return text + "@example.com"
	case "number", "range":
		return "1"
	case "url":
		return "https://example.com/" + text
	case "tel":
		return "5555550100"
	case "date":
		return "2026-01-15"
	case "color":
		return "#336699"
	}
	return text
}
