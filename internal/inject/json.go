package inject

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Limits on the points taken from one JSON body.
const (
	maxJSONPoints = 50
	maxJSONDepth  = 8
)

// keptHeaders are captured request headers worth replaying: what an API
// needs to accept the request. Browser-managed headers (cookies, origin,
// fetch metadata, encodings) are left to the HTTP client.
func keptHeader(name string) bool {
	n := strings.ToLower(name)
	switch {
	case n == "accept", n == "authorization", n == "content-type", n == "soapaction":
		return true
	case strings.HasPrefix(n, "x-") && n != "x-forwarded-for":
		return true
	}
	return false
}

// FromRequest returns the points of a request captured from a page's
// scripts: its query parameters, and the fields of a JSON, XML,
// multipart, or form-urlencoded body. headers are the request's headers; those an API
// may need (Accept, Authorization, X-*) are sent with every payload.
func FromRequest(method string, u *url.URL, contentType, body string, headers map[string]string, source string) []Point {
	hdr := http.Header{}
	for k, v := range headers {
		if keptHeader(k) && !strings.EqualFold(k, "Content-Type") {
			hdr.Set(k, v)
		}
	}
	mt, _, _ := mime.ParseMediaType(contentType)
	base := Point{Method: strings.ToUpper(method), URL: u, Source: source, Header: hdr}
	var bodyPoints []Point
	switch {
	case strings.HasSuffix(mt, "json") && json.Valid([]byte(body)):
		base.JSON = []byte(body)
		bodyPoints = jsonPoints(base)
	case (mt == "application/xml" || mt == "text/xml" || strings.HasSuffix(mt, "+xml")) && body != "":
		base.XML, base.XMLType = []byte(body), contentType
		bodyPoints = xmlPoints(base)
	case mt == "multipart/form-data":
		if fields, files, ok := parseMultipart(contentType, body); ok {
			base.Body, base.Files, base.Multipart = fields, files, true
			names := make([]string, 0, len(fields))
			for name := range fields {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				p := base
				p.Location, p.Name, p.Value = LocMultipart, name, fields.Get(name)
				bodyPoints = append(bodyPoints, p)
			}
		}
	case mt == "application/x-www-form-urlencoded":
		if v, err := url.ParseQuery(body); err == nil {
			base.Body = v
			names := make([]string, 0, len(v))
			for name := range v {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				p := base
				p.Location, p.Name, p.Value = LocForm, name, v.Get(name)
				bodyPoints = append(bodyPoints, p)
			}
		}
	}
	var out []Point
	q := u.Query()
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := base
		p.Location, p.Name, p.Value = LocQuery, name, q.Get(name)
		out = append(out, p)
	}
	return append(out, bodyPoints...)
}

// jsonPoints returns a point per string or number field of base.JSON.
func jsonPoints(base Point) []Point {
	dec := json.NewDecoder(bytes.NewReader(base.JSON))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil
	}
	var out []Point
	var walk func(v any, path []any)
	walk = func(v any, path []any) {
		if len(out) >= maxJSONPoints || len(path) > maxJSONDepth {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k], append(append([]any{}, path...), k))
			}
		case []any:
			for i, el := range x {
				walk(el, append(append([]any{}, path...), i))
			}
		case string, json.Number:
			if len(path) == 0 {
				return // a bare scalar body
			}
			p := base
			p.Location, p.JSONPath, p.Name, p.Value = LocJSON, path, PathString(path), fmt.Sprint(x)
			out = append(out, p)
		}
	}
	walk(doc, nil)
	return out
}

// PathString renders a JSON path: user.name, items[0].id.
func PathString(path []any) string {
	var b strings.Builder
	for _, el := range path {
		switch x := el.(type) {
		case int:
			b.WriteString("[" + strconv.Itoa(x) + "]")
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			fmt.Fprint(&b, x)
		}
	}
	return b.String()
}

// replaceJSON returns doc with the value at path replaced by the string val.
// Numbers elsewhere keep their exact text.
func replaceJSON(doc []byte, path []any, val string) ([]byte, error) {
	return setJSON(doc, map[string]any{"": val}, path)
}

// SetJSON returns doc with the value at path set to val.
func SetJSON(doc []byte, path []any, val any) ([]byte, error) {
	return setJSON(doc, map[string]any{"": val}, path)
}

// setJSON sets the value at path to vals[""], and, for each other key k of
// vals, the field k beside it (in the same object) to vals[k].
func setJSON(doc []byte, vals map[string]any, path []any) ([]byte, error) {
	val := vals[""]
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if len(path) == 0 {
		return nil, errors.New("inject: empty JSON path")
	}
	cur := root
	for i, el := range path {
		last := i == len(path)-1
		switch c := cur.(type) {
		case map[string]any:
			k, ok := el.(string)
			if !ok {
				return nil, errors.New("inject: JSON path does not match the body")
			}
			if last {
				c[k] = val
				for sib, v := range vals {
					if sib != "" {
						c[sib] = v
					}
				}
			} else {
				cur = c[k]
			}
		case []any:
			idx, ok := el.(int)
			if !ok || idx >= len(c) {
				return nil, errors.New("inject: JSON path does not match the body")
			}
			if last {
				c[idx] = val
			} else {
				cur = c[idx]
			}
		default:
			return nil, errors.New("inject: JSON path does not match the body")
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // payloads must arrive as written
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// jsonSiblings returns the other keys of the object holding path's field.
func jsonSiblings(doc []byte, path []any) []string {
	var root any
	if json.Unmarshal(doc, &root) != nil || len(path) == 0 {
		return nil
	}
	cur := root
	for _, el := range path[:len(path)-1] {
		switch c := cur.(type) {
		case map[string]any:
			k, _ := el.(string)
			cur = c[k]
		case []any:
			i, ok := el.(int)
			if !ok || i >= len(c) {
				return nil
			}
			cur = c[i]
		default:
			return nil
		}
	}
	obj, ok := cur.(map[string]any)
	if !ok {
		return nil
	}
	self, _ := path[len(path)-1].(string)
	var out []string
	for k := range obj {
		if k != self {
			out = append(out, k)
		}
	}
	return out
}
