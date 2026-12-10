package xss

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// HTML in JSON: an API that answers with a fragment of HTML the page's
// script writes into the page (WebGoat's lessons: "output": "We have
// charged credit card: <input>"). A JSON answer says nothing of how its
// strings are used; a string the server built as HTML, with markup of its
// own, says the page inserts it as HTML. Such a field carrying the input
// is judged as an HTML page would be, on the field's own text.

// serverMarkup is markup in a string: an HTML element's tag (not a Java
// stack trace's <init>, or a generic type's <String>).
var serverMarkup = regexp.MustCompile(`(?i)</?(?:a|b|i|u|p|br|hr|div|span|pre|code|em|strong|small|font|center|sup|sub|img|table|thead|tbody|tr|td|th|ul|ol|li|dl|dt|dd|h[1-6]|blockquote|section|article|header|footer|nav|label|button|input|select|option|textarea|form|iframe)(?:\s[^<>]*)?/?>`)

// isJSON reports a JSON answer.
func isJSON(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json")
}

// htmlFields returns the JSON answer's string fields (by path) that hold
// marker and markup besides it, the server's.
func htmlFields(body []byte, marker string) map[string]string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	out := map[string]string{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, e)
			}
		case []any:
			for _, e := range x {
				walk(path+"[]", e)
			}
		case string:
			if !strings.Contains(x, marker) {
				return
			}
			// The server's markup: tags the string holds that aren't the
			// input's (the probe's characters sit between yx markers, the
			// payloads' between yw ones).
			for _, tag := range serverMarkup.FindAllString(x, -1) {
				if !strings.Contains(tag, "yw") && !strings.Contains(tag, "yx") && !strings.Contains(tag, marker) {
					out[path] = x
					break
				}
			}
		}
	}
	walk("", v)
	return out
}

// asHTML returns ex with the body replaced by the JSON fields that hold
// marker as HTML (joined), and the fields' names; nil when none do.
func asHTML(ex *httpx.Exchange, marker string) (*httpx.Exchange, []string) {
	if ex == nil || !isJSON(ex) {
		return nil, nil
	}
	fields := htmlFields(ex.Body, marker)
	if len(fields) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, k := range names {
		b.WriteString(fields[k])
		b.WriteString("\n")
	}
	c := *ex
	c.Body = b.Bytes()
	h := http.Header{}
	for k, v := range ex.Response.Header {
		h[k] = v
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	resp := *ex.Response
	resp.Header = h
	c.Response = &resp
	return &c, names
}

// fieldsAt returns the strings at the given paths of a JSON answer, joined
// as an HTML page: the payloads' answers, read where the probe's was.
func fieldsAt(ex *httpx.Exchange, paths []string) *httpx.Exchange {
	if ex == nil || !isJSON(ex) {
		return nil
	}
	var v any
	if json.Unmarshal(ex.Body, &v) != nil {
		return nil
	}
	want := map[string]bool{}
	for _, p := range paths {
		want[p] = true
	}
	var b bytes.Buffer
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, x[k])
			}
		case []any:
			for _, e := range x {
				walk(path+"[]", e)
			}
		case string:
			if want[path] {
				b.WriteString(x)
				b.WriteString("\n")
			}
		}
	}
	walk("", v)
	c := *ex
	c.Body = b.Bytes()
	resp := *ex.Response
	resp.Header = resp.Header.Clone()
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	c.Response = &resp
	return &c
}
