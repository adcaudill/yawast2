package inject

import (
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// notInjectable are form control types that aren't tested: buttons (their
// value names the action), and file inputs (multipart forms send a small
// file for them). Every other control is: text-like inputs, hidden
// fields, selects, textareas, checkboxes and radio buttons (their values
// reach the server like any other), and date, range, and color inputs
// (browsers constrain them; servers needn't).
var notInjectable = map[string]bool{"submit": true, "image": true, "reset": true, "button": true, "file": true}

// antiForgery names a form's anti-forgery token: sent as the page gave it,
// never injected into, as anything else is rejected before the form's
// handler runs (Gitea's _csrf: a 303 back home, thousands of times a scan).
// The CSRF checks test whether it's validated.
var antiForgery = httpx.AntiForgeryField

// methodOverride is a hidden field the framework reads to route the form
// (Laravel's, Rails's, Symfony's, method-override's _method: PUT, PATCH,
// DELETE), before the application's code sees the request: a payload in
// it routes the request elsewhere, or nowhere, and reaches no sink
// (BookStack: 1,749 requests a scan).
func methodOverride(fld htmlx.Field) bool {
	if fld.Type != "hidden" || !strings.EqualFold(fld.Name, "_method") {
		return false
	}
	switch strings.ToUpper(fld.Value) {
	case "PUT", "PATCH", "DELETE", "POST", "GET":
		return true
	}
	return false
}

// GuardedByToken reports whether a point is sent in a form with an
// anti-forgery token (a request other than GET, the token in its body):
// another site can't make a visitor's browser send it.
func GuardedByToken(p Point) bool {
	if p.Method == "GET" || p.Method == "HEAD" {
		return false
	}
	for k, vs := range p.Body {
		if antiForgery.MatchString(k) && len(vs) > 0 && vs[0] != "" {
			return true
		}
	}
	return false
}

// excludedTypes are never sent: they need user interaction or file content.
var excludedTypes = map[string]bool{"file": true, "image": true, "reset": true, "button": true}

// submitted returns the form's fields as a browser submits them by
// default: checkboxes only when checked, one radio button per name (the
// checked one, or the first, as if the user picked it), and no submit
// buttons beyond the first (the one a user would press).
func submitted(f htmlx.Form) url.Values {
	values := url.Values{}
	radio := map[string]bool{}
	submit := false
	for _, fld := range f.Fields {
		switch {
		case excludedTypes[fld.Type]:
			continue
		case fld.Type == "checkbox" && !fld.Checked:
			continue
		case fld.Multiple:
			// All that's selected, or nothing: one of a record's tags would
			// take the others off it, and an empty one is refused (NetBox).
			for _, v := range fld.Chosen {
				values.Add(fld.Name, v)
			}
			continue
		case fld.Type == "radio":
			if radio[fld.Name] {
				continue
			}
			v := fld.Value
			for _, other := range f.Fields {
				if other.Type == "radio" && other.Name == fld.Name && other.Checked {
					v = other.Value
					break
				}
			}
			radio[fld.Name] = true
			values.Add(fld.Name, v)
			continue
		case fld.Type == "submit":
			if submit {
				continue
			}
			submit = true
		}
		values.Add(fld.Name, fld.Value)
	}
	return values
}

// cancels is a button that leaves a form without sending it.
var cancels = regexp.MustCompile(`(?i)^\s*(?:cancel|abort|(?:go )?back|annuler|abbrechen|cancelar|annulla)\s*$`)

// withoutCancel drops a form's Cancel buttons where it has another to press,
// named or not (Dolibarr's nameless Save beside cancel=Cancel): the server
// ignores all the form says when one is sent.
func withoutCancel(f htmlx.Form) htmlx.Form {
	cancel := func(fld htmlx.Field) bool {
		return fld.Type == "submit" && (cancels.MatchString(fld.Name) || cancels.MatchString(fld.Value))
	}
	other := slices.ContainsFunc(f.PlainButtons, func(l string) bool { return !cancels.MatchString(l) }) ||
		slices.ContainsFunc(f.Fields, func(fld htmlx.Field) bool { return fld.Type == "submit" && !cancel(fld) })
	if other {
		f.Fields = slices.DeleteFunc(slices.Clone(f.Fields), cancel)
	}
	return f
}

// safeSubmit picks the submit button a form is sent with. A browser sends
// only the button pressed, so a form that looks destructive because of one
// button (DVWA's "Clear Guestbook" beside "Sign Guestbook", a Delete
// beside Save) is sent with another that doesn't, alone: its other
// buttons, and their labels, are left out. A button known only by its text
// can't be told from the others' labels; the form stays as it is (and is
// held). Where every named button looks destructive, but the form has
// another without a name, it's sent as that one sends it, with none of them
// (Gitea's Comment, beside a Close Issue named status).
func safeSubmit(f htmlx.Form) htmlx.Form {
	f = withoutCancel(f)
	var buttons []int
	for i, fld := range f.Fields {
		if fld.Type == "submit" {
			buttons = append(buttons, i)
		}
	}
	if len(buttons) == 0 || !FormHazard(f).Found() {
		return f
	}
	for _, keep := range append(buttons, -1) {
		v := f
		v.Fields, v.Labels = nil, nil
		var others []string
		for i, fld := range f.Fields {
			if fld.Type == "submit" && i != keep {
				for _, s := range []string{fld.Value, fld.Name} {
					if s = strings.TrimSpace(s); s != "" {
						others = append(others, strings.ToLower(s))
					}
				}
				continue
			}
			v.Fields = append(v.Fields, fld)
		}
		for _, l := range f.Labels {
			ll := strings.ToLower(l)
			drop := false
			for _, o := range others {
				drop = drop || strings.Contains(ll, o)
			}
			if !drop {
				v.Labels = append(v.Labels, l)
			}
		}
		if keep == -1 && len(f.PlainButtons) == 0 {
			break // no other button to press
		}
		if !FormHazard(v).Found() {
			return v
		}
	}
	return f
}

// FromForm returns one point per injectable field of form. GET forms produce
// query points; other methods produce form-body points, multipart ones
// (with a small file for each file input) for multipart/form-data forms.
func FromForm(f htmlx.Form, source string) []Point {
	f = safeSubmit(f)
	values := submitted(f)
	intent := formintent.Classify(f.Action, f)
	var restore url.Values
	if editForm(f) {
		restore = cloneValues(values)
	}
	// Empty visible fields get a plausible value, as a person fills them:
	// a field tested with the others empty would only show the form's
	// validation (Struts' showcase answers an empty age with its form
	// again, never reaching the message S2-048 evaluates).
	filled := fill(f, values)
	complete(f, values, restore != nil)
	var files []string
	multipart := f.Method != "GET" && strings.EqualFold(strings.TrimSpace(f.Enctype), "multipart/form-data")
	for _, fld := range f.Fields {
		if multipart && fld.Type == "file" && fld.Name != "" {
			files = append(files, fld.Name)
		}
	}

	var generated []string
	if restore == nil && f.Method != "GET" {
		for _, fld := range f.Fields {
			switch {
			case fld.Type == "text" && generatedCode.MatchString(fld.Value),
				intent == formintent.Create && fld.Value == "" && uniqueField.MatchString(fld.Name) &&
					(fld.Type == "text" || fld.Type == "email") && (fld.MaxLength == 0 || fld.MaxLength >= 24) && fld.Rule.Pattern == "":
				generated = append(generated, fld.Name)
			}
		}
	}
	many, now := formintent.SavesMany(f), time.Now()
	var pts []Point
	seen := map[string]bool{}
	for _, fld := range f.Fields {
		if notInjectable[fld.Type] || seen[fld.Name] || (fld.Type == "hidden" && antiForgery.MatchString(fld.Name)) || methodOverride(fld) {
			continue
		}
		// A setting chosen from a list in an edit form (the account's
		// language, time zone, theme) is one a site applies on every page
		// it serves the account: a payload kept there (OpenProject's
		// language "en')", a regex built from it) breaks every page, and
		// the request that would put it back with them. Not tested.
		if intent == formintent.Edit && choiceField[fld.Type] {
			continue
		}
		seen[fld.Name] = true // one point per name (radio groups, repeated names)
		value := values.Get(fld.Name)
		if value == "" {
			value = fld.Value
		}
		p := Point{Method: f.Method, Name: fld.Name, Value: value, Source: source, Context: f.Labels, Confirms: f.Confirms, Restore: restore,
			Intent: intent, Rule: fld.Rule, Generated: generated, Filled: filled, SavesMany: many, Seen: now}
		if f.Method == "GET" {
			u := *f.Action
			u.RawQuery = values.Encode()
			p.URL = &u
			p.Location = LocQuery
		} else {
			p.URL = f.Action
			p.Location = LocForm
			p.Body = values
			if multipart {
				p.Location, p.Multipart, p.Files = LocMultipart, true, files
			}
		}
		pts = append(pts, p)
	}
	return pts
}

// generatedCode is a code a page numbers records with, as it fills a text
// field with the next: CU2612-0003 (Dolibarr's customers), INV-00042.
var generatedCode = regexp.MustCompile(`^[A-Za-z]{1,6}[\w-]*?\d{3,8}$`)

var lastDigits = regexp.MustCompile(`\d+$`)

// uniqueField names a field whose value no other record may have: a new
// user's login, a product's reference.
var uniqueField = regexp.MustCompile(`(?i)(?:^|\[)(?:ref|reference|code|slug|sku)\]?$|(?:^|[\[_.-])(?:login|user_?name|e?mail|api_?key)\]?$`)

// anotherCode is a code like v, with other digits at its end (an address's
// name's): the last four, as a code's length is often checked; eight where v
// has none, as the hundreds of records a scan makes would share some of four.
func anotherCode(v string) string {
	if name, domain, ok := strings.Cut(v, "@"); ok {
		return anotherCode(name) + "@" + domain
	}
	n := 4
	if !lastDigits.MatchString(v) {
		n = 8
		v += strings.Repeat("0", n)
	}
	return lastDigits.ReplaceAllStringFunc(v, func(d string) string {
		b := []byte(d)
		for i := max(0, len(b)-n); i < len(b); i++ {
			b[i] = byte('0' + rand.IntN(10)) //nolint:gosec // only to differ from the codes used
		}
		return string(b)
	})
}

func fill(f htmlx.Form, values url.Values) []string {
	var filled []string
	for _, fld := range f.Fields {
		if fld.Name != "" && values.Has(fld.Name) && values.Get(fld.Name) == "" && fillable[fld.Type] {
			values.Set(fld.Name, PlausibleValue(fld))
			filled = append(filled, fld.Name)
		}
	}
	return filled
}

// AsShown returns what a browser sends for the form as the page shows it,
// with its empty fields filled in and its choices made, unless it edits a
// record (edit).
func AsShown(f htmlx.Form, edit bool) url.Values {
	f = safeSubmit(f)
	values := submitted(f)
	if !edit {
		fill(f, values)
		complete(f, values, false)
	}
	return values
}

// complete makes the choices a form that writes needs before it's
// accepted: a list left on its "choose one" entry gets the first real
// one, and a box that must be ticked (terms) is. An edit form's choices
// are the record's own, and a search form's empty ones mean any.
func complete(f htmlx.Form, values url.Values, edit bool) {
	if edit {
		return
	}
	for _, fld := range f.Fields {
		// Something from a list that takes several, as a person picks.
		if fld.Multiple && fld.Name != "" && fld.Value != "" && !values.Has(fld.Name) {
			values.Set(fld.Name, fld.Value)
		}
		if fld.Name == "" || fld.ReadOnly || (f.Method == http.MethodGet && !fld.Rule.Required) {
			continue
		}
		switch {
		case fld.Type == "select" && fld.Choice != "" && values.Has(fld.Name) && values.Get(fld.Name) == fld.Value:
			values.Set(fld.Name, fld.Choice)
		case fld.Type == "select" && values.Has(fld.Name) && values.Get(fld.Name) == "":
			values.Set(fld.Name, PlausibleValue(fld))
		case fld.Type == "checkbox" && fld.Rule.Required && !values.Has(fld.Name):
			v := fld.Value
			if v == "" {
				v = "on" // what a browser sends for a box without a value
			}
			values.Set(fld.Name, v)
		}
	}
}

// EditPoint is what each input of a form that edits a record has in common:
// where it's sent, and how the record is put back. It's for a form with no
// input of its own to test (NetBox's preferences, all lists), which a
// browser may still be seen sending. False if the form edits none.
func EditPoint(f htmlx.Form) (Point, bool) {
	if f.Action == nil || f.Method == http.MethodGet || !editForm(f) {
		return Point{}, false
	}
	return Point{Method: f.Method, URL: f.Action, Restore: AsShown(f, true),
		Intent: formintent.Classify(f.Action, f), SavesMany: formintent.SavesMany(f)}, true
}

// editForm reports whether a form edits a record that exists, so sending
// it again with its own values puts the record back.
func editForm(f htmlx.Form) bool {
	return formintent.Classify(f.Action, f) == formintent.Edit || formintent.EditsRecord(f)
}

// choiceField are the field types a person picks a value from.
var choiceField = map[string]bool{"select": true, "select-one": true, "select-multiple": true, "radio": true, "checkbox": true}

// fillable are the field types FromForm gives a plausible value when empty:
// those a person types into (not hidden fields, choices, or buttons).
var fillable = map[string]bool{"": true, "text": true, "textarea": true, "email": true, "number": true, "tel": true,
	"url": true, "search": true, "date": true}

// FromURL returns a query point for each parameter in u's query string.
func FromURL(u *url.URL, source string) []Point {
	q := u.Query()
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)

	pts := make([]Point, 0, len(names))
	for _, name := range names {
		pts = append(pts, Point{Method: "GET", URL: u, Location: LocQuery, Name: name, Value: q.Get(name), Source: source})
	}
	return pts
}
