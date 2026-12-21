package inject

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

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

// safeSubmit picks the submit button a form is sent with. A browser sends
// only the button pressed, so a form that looks destructive because of one
// button (DVWA's "Clear Guestbook" beside "Sign Guestbook", a Delete
// beside Save) is sent with another that doesn't, alone: its other
// buttons, and their labels, are left out. A button known only by its text
// can't be told from the others' labels; the form stays as it is (and is
// held).
func safeSubmit(f htmlx.Form) htmlx.Form {
	var buttons []int
	for i, fld := range f.Fields {
		if fld.Type == "submit" {
			buttons = append(buttons, i)
		}
	}
	if len(buttons) < 2 || !FormHazard(f).Found() {
		return f
	}
	for _, keep := range buttons {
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
	var restore url.Values
	if f.Method != "GET" && editForm(f) && !strings.EqualFold(strings.TrimSpace(f.Enctype), "multipart/form-data") {
		restore = cloneValues(values)
	}
	// Empty visible fields get a plausible value, as a person fills them:
	// a field tested with the others empty would only show the form's
	// validation (Struts' showcase answers an empty age with its form
	// again, never reaching the message S2-048 evaluates).
	for _, fld := range f.Fields {
		if fld.Name != "" && values.Has(fld.Name) && values.Get(fld.Name) == "" && fillable[fld.Type] {
			values.Set(fld.Name, PlausibleFor(fld.Name, fld.Type, "yawast"))
		}
	}
	var files []string
	multipart := f.Method != "GET" && strings.EqualFold(strings.TrimSpace(f.Enctype), "multipart/form-data")
	for _, fld := range f.Fields {
		if multipart && fld.Type == "file" && fld.Name != "" {
			files = append(files, fld.Name)
		}
	}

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
		if restore != nil && choiceField[fld.Type] {
			continue
		}
		seen[fld.Name] = true // one point per name (radio groups, repeated names)
		value := values.Get(fld.Name)
		if value == "" {
			value = fld.Value
		}
		p := Point{Method: f.Method, Name: fld.Name, Value: value, Source: source, Context: f.Labels, Confirms: f.Confirms, Restore: restore}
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

// editForm reports whether a form edits a record that exists, so sending
// it again with its own values puts the record back: it routes as PUT or
// PATCH (Rails's, Laravel's _method), or a field a person sees came filled
// in on a page that edits (a profile's name). A form whose path says it creates (/labels/new,
// /create, /add) creates, whatever defaults it shows, and isn't sent
// again: that would make another record.
func editForm(f htmlx.Form) bool {
	segs := strings.Split(strings.TrimSuffix(strings.ToLower(f.Action.Path), "/"), "/")
	if last := segs[len(segs)-1]; last == "new" || last == "create" || last == "add" {
		return false
	}
	for _, fld := range f.Fields {
		if methodOverride(fld) && (strings.EqualFold(fld.Value, "PUT") || strings.EqualFold(fld.Value, "PATCH")) {
			return true
		}
	}
	if !editPath.MatchString(f.Action.Path) {
		return false // a search with its last query, an order form's default note
	}
	for _, fld := range f.Fields {
		if fillable[fld.Type] && fld.Type != "date" && fld.Value != "" && !fld.ReadOnly {
			return true
		}
	}
	return false
}

// editPath is a path that edits an account or a record: its settings, its
// profile, its edit page.
var editPath = regexp.MustCompile(`(?i)setting|preference|profile|account|/edit|/update|/my(?:/|$)|/me(?:/|$)`)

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
