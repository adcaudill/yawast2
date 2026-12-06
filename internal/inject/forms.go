package inject

import (
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// injectableTypes are form control types whose values are free-form input.
// Other controls (submit, checkbox, ...) are still sent with their default
// values but are not targeted.
var injectableTypes = map[string]bool{
	"text": true, "search": true, "email": true, "url": true, "tel": true,
	"number": true, "password": true, "hidden": true, "textarea": true,
	"select": true,
}

// excludedTypes are never sent: they need user interaction or file content.
var excludedTypes = map[string]bool{"file": true, "image": true, "reset": true, "button": true}

// FromForm returns one point per injectable field of form. GET forms produce
// query points; other methods produce form-body points, multipart ones
// (with a small file for each file input) for multipart/form-data forms.
func FromForm(f htmlx.Form, source string) []Point {
	values := url.Values{}
	var files []string
	multipart := f.Method != "GET" && strings.EqualFold(strings.TrimSpace(f.Enctype), "multipart/form-data")
	for _, fld := range f.Fields {
		if multipart && fld.Type == "file" && fld.Name != "" {
			files = append(files, fld.Name)
		}
		if excludedTypes[fld.Type] {
			continue
		}
		values.Add(fld.Name, fld.Value)
	}

	var pts []Point
	for _, fld := range f.Fields {
		if !injectableTypes[fld.Type] {
			continue
		}
		p := Point{Method: f.Method, Name: fld.Name, Value: fld.Value, Source: source, Context: f.Labels, Confirms: f.Confirms}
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
