package grpcx

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/adcaudill/yawast2/internal/inject"
)

// Blackbox renders a protobuf message without its schema, as JSON-like
// text keyed by field number: text where the bytes are printable UTF-8, a
// nested message where they parse as one, base64 otherwise. Error messages
// and reflected input show in it as they would in the schema's JSON.
func Blackbox(b []byte) string {
	v, ok := decodeBlackbox(b, 0)
	if !ok {
		return `"` + base64.StdEncoding.EncodeToString(b) + `"`
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func decodeBlackbox(b []byte, depth int) (map[string]any, bool) {
	if depth > 8 || len(b) == 0 {
		return nil, len(b) == 0
	}
	fields := map[string][]any{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || num <= 0 || num > 1<<20 {
			return nil, false
		}
		b = b[n:]
		var v any
		switch typ {
		case protowire.VarintType:
			x, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, false
			}
			v, n = x, m
		case protowire.Fixed32Type:
			x, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return nil, false
			}
			v, n = x, m
		case protowire.Fixed64Type:
			x, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return nil, false
			}
			if f := math.Float64frombits(x); !math.IsNaN(f) && math.Abs(f) > 1e-6 && math.Abs(f) < 1e15 {
				v = f
			} else {
				v = x
			}
			n = m
		case protowire.BytesType:
			x, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, false
			}
			v, n = bytesValue(x, depth), m
		default:
			return nil, false
		}
		key := fmt.Sprint(num)
		fields[key] = append(fields[key], v)
		b = b[n:]
	}
	out := map[string]any{}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if vs := fields[k]; len(vs) == 1 {
			out[k] = vs[0]
		} else {
			out[k] = vs
		}
	}
	return out, true
}

func bytesValue(x []byte, depth int) any {
	if utf8.Valid(x) && printableText(string(x)) {
		return string(x)
	}
	if m, ok := decodeBlackbox(x, depth+1); ok && len(m) > 0 {
		return m
	}
	return base64.StdEncoding.EncodeToString(x)
}

func printableText(s string) bool {
	if s == "" {
		return true
	}
	bad := 0
	for _, r := range s {
		if r < 0x20 && !strings.ContainsRune("\t\n\r", r) {
			bad++
		}
	}
	return bad == 0
}

// FirstMessage returns the first message of a captured request body: gRPC
// framing, binary or as gRPC-Web's base64 text.
func FirstMessage(body []byte) ([]byte, bool) {
	for _, b := range [][]byte{body, webText(body)} {
		if msgs, _, err := Unframe(b); err == nil && len(msgs) > 0 {
			return msgs[0], true
		}
	}
	return nil, false
}

// replaceAt returns msg with the string field at path (field numbers, and
// for repeated fields the occurrence) set to val, every other byte kept.
func replaceAt(msg []byte, path []any, val string) ([]byte, bool) {
	if len(path) == 0 {
		return nil, false
	}
	key, _ := path[0].(string)
	rest := path[1:]
	occurrence := 0
	if len(rest) > 0 {
		if i, ok := rest[0].(int); ok {
			occurrence, rest = i, rest[1:]
		}
	}
	var out []byte
	seen, done := 0, false
	b := msg
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false
		}
		m := protowire.ConsumeFieldValue(num, typ, b[n:])
		if m < 0 {
			return nil, false
		}
		field := b[:n+m]
		if !done && fmt.Sprint(num) == key && typ == protowire.BytesType {
			if seen == occurrence {
				inner, _ := protowire.ConsumeBytes(b[n : n+m])
				var nv []byte
				if len(rest) == 0 {
					nv = []byte(val)
				} else if sub, ok := replaceAt(inner, rest, val); ok {
					nv = sub
				} else {
					return nil, false
				}
				field = protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), nv)
				done = true
			}
			seen++
		}
		out = append(out, field...)
		b = b[n+m:]
	}
	return out, done
}

// BlackboxPoints makes a captured request's text fields injection points,
// without a schema: the message as JSON keyed by field number, and each
// payload written into the original bytes in place of the field's.
func BlackboxPoints(c *Client, fullMethod string, body []byte, source string, destructive bool) []inject.Point {
	name := fullMethod[strings.LastIndex(fullMethod, "/")+1:]
	safety := Classify(Method{Name: name})
	if safety == Destructive && !destructive {
		return nil
	}
	raw, ok := FirstMessage(body)
	if !ok {
		return nil
	}
	tree, ok := decodeBlackbox(raw, 0)
	if !ok || len(tree) == 0 {
		return nil
	}
	js, _ := json.Marshal(tree)
	var out []inject.Point
	for _, p := range inject.FromRequest("POST", c.URL(fullMethod), "application/json", string(js), nil, source) {
		if p.Location != inject.LocJSON || len(p.JSONPath) == 0 {
			continue
		}
		if _, isText := leaf(tree, p.JSONPath).(string); !isText {
			continue
		}
		path := p.JSONPath
		p.Encode = func(j []byte) ([]byte, error) {
			var v any
			if err := json.Unmarshal(j, &v); err != nil {
				return nil, err
			}
			s, ok := leaf(v, path).(string)
			if !ok {
				return nil, errFraming
			}
			nm, ok := replaceAt(raw, path, s)
			if !ok {
				return nil, errFraming
			}
			return Frame(nm), nil
		}
		parts := make([]string, len(path))
		for i, s := range path {
			parts[i] = fmt.Sprint(s)
		}
		p.Name = name + ".#" + strings.Join(parts, ".")
		p.Header = c.Headers()
		p.Decode = func(b []byte, resp *http.Response) []byte { return Render(nil, b, resp) }
		p.HTTP2 = c.Protocol == Native
		p.ReadOnly = safety == ReadOnly
		if safety != ReadOnly {
			p.Operation = fullMethod
		}
		p.Context = []string{name}
		out = append(out, p)
	}
	return out
}

// leaf is the value at a JSON path in a decoded tree (its lists may be a
// single value, as decodeBlackbox writes one occurrence).
func leaf(v any, path []any) any {
	for _, step := range path {
		switch k := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}
