package inject

import (
	"net/url"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// Fill gives a form's fields values, as a person would: their own, or a
// plausible one for empty visible fields. Buttons and file inputs are left
// out.
func Fill(fields []htmlx.Field) url.Values {
	v := url.Values{}
	for _, f := range fields {
		if f.Name == "" || v.Has(f.Name) {
			continue
		}
		switch f.Type {
		case "submit", "button", "reset", "image", "file":
			continue
		}
		value := f.Value
		if value == "" && f.Type != "hidden" {
			value = Plausible(f.Type, "yawast")
		}
		v.Set(f.Name, value)
	}
	return v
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
