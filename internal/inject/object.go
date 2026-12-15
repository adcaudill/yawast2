package inject

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Object builds a request with the point's value replaced by an object of
// one key, {op: arg}, as a document database reads a query operator: in a
// JSON body, the field becomes {"$ne": "x"}; in a query string or form, the
// parameter is sent as name[$ne]=x, which Express (qs), PHP, and Rack parse
// into the same object. siblings names other fields of the same request
// (a login's password) that get the same treatment, with their own args.
// An empty op sends the plain values instead, as the control.
func (p Point) Object(ctx context.Context, op, arg string, siblings map[string]string) (*http.Request, error) {
	switch p.Location {
	case LocJSON:
		wrap := func(a string) any {
			if op == "" {
				return a
			}
			return map[string]any{op: a}
		}
		vals := map[string]any{"": wrap(arg)}
		for k, a := range siblings {
			vals[k] = wrap(a)
		}
		body, err := setJSON(p.JSON, vals, p.JSONPath)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		p.copyHeaders(req)
		return req, nil
	case LocQuery, LocForm:
		var vals url.Values
		if p.Location == LocQuery {
			vals = p.URL.Query()
		} else {
			vals = cloneValues(p.Body)
		}
		set := func(name, a string) {
			vals.Del(name)
			if op == "" {
				vals.Set(name, a)
			} else {
				vals.Set(name+"["+op+"]", a)
			}
		}
		set(p.Name, arg)
		for k, a := range siblings {
			set(k, a)
		}
		u := *p.URL
		if p.Location == LocQuery {
			u.RawQuery = vals.Encode()
			req, err := http.NewRequestWithContext(ctx, p.Method, u.String(), nil)
			if err != nil {
				return nil, err
			}
			p.copyHeaders(req)
			return req, nil
		}
		req, err := http.NewRequestWithContext(ctx, p.Method, u.String(), strings.NewReader(vals.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		p.copyHeaders(req)
		return req, nil
	}
	return nil, fmt.Errorf("%w: %s", errNoObject, p.Location)
}

var errNoObject = errors.New("inject: no object form for this location")

// Siblings returns the names of the fields beside the point's in the same
// request (other form or query parameters, or keys of the same JSON object)
// that match match.
func (p Point) Siblings(match func(string) bool) []string {
	var out []string
	switch p.Location {
	case LocQuery:
		for k := range p.URL.Query() {
			if k != p.Name && match(k) {
				out = append(out, k)
			}
		}
	case LocForm:
		for k := range p.Body {
			if k != p.Name && match(k) {
				out = append(out, k)
			}
		}
	case LocJSON:
		for _, k := range jsonSiblings(p.JSON, p.JSONPath) {
			if match(k) {
				out = append(out, k)
			}
		}
	}
	return out
}

func (p Point) copyHeaders(req *http.Request) {
	for k, vs := range p.Header {
		req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
	}
}

// JSONValue builds a request with a JSON body point's field set to v, any
// JSON value (an array, a number), as the client might send it.
func (p Point) JSONValue(ctx context.Context, v any) (*http.Request, error) {
	if p.Location != LocJSON {
		return nil, errors.New("inject: not a JSON body field")
	}
	body, err := setJSON(p.JSON, map[string]any{"": v}, p.JSONPath)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	p.copyHeaders(req)
	return req, nil
}
