package deser

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// A format is a serialization a server may load from client input.
type format string

const (
	fmtJava       format = "Java serialization"
	fmtDotNetBF   format = ".NET BinaryFormatter"
	fmtPickle     format = "Python pickle"
	fmtPHP        format = "PHP serialize"
	fmtRuby       format = "Ruby Marshal"
	fmtJSONNet    format = "Json.NET with type names ($type)"
	fmtJavaJSON   format = "Java JSON with type names (fastjson @type, Jackson)"
	fmtYAMLTagged format = "YAML with language tags"
	// fmtJSON is plain JSON: no pattern of its own, but node-serialize
	// loads it too (and runs functions it marks).
	fmtJSON format = "JSON"
)

// language says what a format's objects can reach, for the finding.
var language = map[format]string{
	fmtJava: "Java", fmtDotNetBF: ".NET", fmtPickle: "Python", fmtPHP: "PHP", fmtRuby: "Ruby",
	fmtJSONNet: ".NET", fmtJavaJSON: "Java", fmtYAMLTagged: "YAML", fmtJSON: "JavaScript (node-serialize)",
	fmtXStream: "Java", fmtXMLDecoder: "Java",
}

// encoding is how a value carries its bytes, outermost first.
type encoding struct {
	urlEscaped bool
	b64        *base64.Encoding // nil: the bytes as they are
	hex        bool
	gzip       bool
}

func (e encoding) String() string {
	var parts []string
	if e.urlEscaped {
		parts = append(parts, "URL-encoded")
	}
	switch {
	case e.b64 == base64.StdEncoding:
		parts = append(parts, "base64")
	case e.b64 == base64.RawStdEncoding:
		parts = append(parts, "base64 (unpadded)")
	case e.b64 == base64.URLEncoding:
		parts = append(parts, "base64url")
	case e.b64 == base64.RawURLEncoding:
		parts = append(parts, "base64url (unpadded)")
	case e.hex:
		parts = append(parts, "hex")
	}
	if e.gzip {
		parts = append(parts, "gzip")
	}
	if len(parts) == 0 {
		return "as is"
	}
	return strings.Join(parts, ", ")
}

// encode wraps data as e describes, so a changed object travels as the
// original did.
func (e encoding) encode(data []byte) string {
	if e.gzip {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write(data)
		_ = w.Close()
		data = b.Bytes()
	}
	var s string
	switch {
	case e.b64 != nil:
		s = e.b64.EncodeToString(data)
	case e.hex:
		s = hex.EncodeToString(data)
	default:
		s = string(data)
	}
	if e.urlEscaped {
		s = url.QueryEscape(s)
	}
	return s
}

// value is a client input that holds a serialized object.
type value struct {
	format format
	enc    encoding
	data   []byte // the object's bytes, decoded
}

var (
	b64Shape = regexp.MustCompile(`^[A-Za-z0-9+/_-]{8,}={0,2}$`)
	hexShape = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){8,}$`)
)

// decodings are the ways a string may carry bytes, most specific first.
func decodings(s string) []struct {
	enc  encoding
	data []byte
} {
	var out []struct {
		enc  encoding
		data []byte
	}
	add := func(e encoding, d []byte) {
		out = append(out, struct {
			enc  encoding
			data []byte
		}{e, d})
		if bytes.HasPrefix(d, []byte{0x1f, 0x8b}) {
			if zr, err := gzip.NewReader(bytes.NewReader(d)); err == nil {
				if u, err := io.ReadAll(io.LimitReader(zr, 1<<20)); err == nil {
					e.gzip = true
					out = append(out, struct {
						enc  encoding
						data []byte
					}{e, u})
				}
			}
		}
	}
	try := func(s string, escaped bool) {
		add(encoding{urlEscaped: escaped}, []byte(s))
		t := strings.TrimSpace(s)
		if hexShape.MatchString(t) {
			if d, err := hex.DecodeString(t); err == nil {
				add(encoding{urlEscaped: escaped, hex: true}, d)
			}
		}
		if b64Shape.MatchString(t) {
			for _, b := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
				if d, err := b.DecodeString(t); err == nil {
					add(encoding{urlEscaped: escaped, b64: b}, d)
					break
				}
			}
		}
	}
	try(s, false)
	if u, err := url.QueryUnescape(s); err == nil && u != s {
		try(u, true)
	}
	return out
}

var (
	phpSerialized = regexp.MustCompile(`^(?:a:\d+:\{|O:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{|C:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{)`)
	pickleText    = regexp.MustCompile(`^(?:\((?:dp|lp)\d*\n|c[a-z_][\w.]*\n[\w.]+\n)`)
	yamlTag       = regexp.MustCompile(`!!python/|!ruby/(?:object|hash|struct)|!!javax?\.|!!java\.`)
)

// detect returns the serialized object s carries, if any.
func detect(s string) (value, bool) {
	if len(s) < 4 {
		return value{}, false
	}
	var jsonCandidate *value
	for _, d := range decodings(s) {
		f := sniff(d.data)
		if f == "" {
			continue
		}
		v := value{format: f, enc: d.enc, data: d.data}
		if f == fmtJSON {
			if jsonCandidate == nil {
				jsonCandidate = &v
			}
			continue
		}
		return v, true
	}
	if jsonCandidate != nil {
		return *jsonCandidate, true
	}
	return value{}, false
}

// sniff names the format of decoded bytes.
func sniff(d []byte) format {
	switch {
	case bytes.HasPrefix(d, []byte{0xac, 0xed, 0x00, 0x05}):
		return fmtJava
	case bytes.HasPrefix(d, []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}):
		return fmtDotNetBF
	case len(d) > 3 && d[0] == 0x80 && d[1] >= 2 && d[1] <= 5 && d[len(d)-1] == '.':
		return fmtPickle
	case pickleText.Match(d) && bytes.HasSuffix(bytes.TrimRight(d, "\n"), []byte(".")):
		return fmtPickle
	case bytes.HasPrefix(d, []byte{0x04, 0x08}) && len(d) > 3 && bytes.IndexByte(rubyTags, d[2]) >= 0:
		return fmtRuby
	case phpSerialized.Match(d) && bytes.HasSuffix(d, []byte("}")):
		return fmtPHP
	case yamlTag.Match(d):
		return fmtYAMLTagged
	}
	t := bytes.TrimSpace(d)
	if len(t) < 2 || (t[0] != '{' && t[0] != '[') || !json.Valid(t) {
		return ""
	}
	switch {
	case bytes.Contains(t, []byte(`"$type"`)):
		return fmtJSONNet
	case bytes.Contains(t, []byte(`"@type"`)) || javaTypedArray.Match(t) || bytes.Contains(t, []byte(`"@class"`)):
		return fmtJavaJSON
	}
	if t[0] == '{' {
		return fmtJSON
	}
	return ""
}

// rubyTags are the type tags a Marshal object may start with.
var rubyTags = []byte(`0TFi"[{}oIuUecmlSf:;@/d`)

// javaTypedArray is Jackson's default typing: ["java.util.ArrayList", [...]].
var javaTypedArray = regexp.MustCompile(`\[\s*"(?:java|javax|org|com|net)\.[\w$.]+"\s*,`)
