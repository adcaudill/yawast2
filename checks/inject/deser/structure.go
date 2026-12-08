package deser

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"regexp"
)

// span is a run of bytes in a decoded object that can be replaced with
// as many other bytes without breaking it: a string's text, or a type's
// name, whose length is written before it.
type span struct{ start, end int }

func (s span) text(d []byte) string { return string(d[s.start:s.end]) }

func printable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

var typeNameChars = regexp.MustCompile(`^[A-Za-z_$][\w$.]*$`)

// dataStrings are the object's string values, by format.
func dataStrings(v value) []span {
	d := v.data
	var out []span
	add := func(start, n int) {
		if n >= 3 && start+n <= len(d) && printable(d[start:start+n]) {
			out = append(out, span{start, start + n})
		}
	}
	switch v.format {
	case fmtJava:
		for i := 4; i+3 < len(d); i++ {
			if d[i] == 0x74 { // TC_STRING
				add(i+3, int(binary.BigEndian.Uint16(d[i+1:])))
			}
		}
	case fmtDotNetBF:
		for i := 17; i+6 < len(d); i++ {
			if d[i] == 0x06 && d[i+5] < 0x80 { // BinaryObjectString: id, length (one byte), text
				add(i+6, int(d[i+5]))
			}
		}
	case fmtPickle:
		for i := 2; i+2 < len(d); i++ {
			switch d[i] {
			case 0x8c: // SHORT_BINUNICODE
				add(i+2, int(d[i+1]))
			case 'X': // BINUNICODE
				if i+5 < len(d) {
					add(i+5, int(binary.LittleEndian.Uint32(d[i+1:])))
				}
			}
		}
	case fmtPHP:
		for _, m := range phpString.FindAllSubmatchIndex(d, -1) {
			n := atoi(d[m[2]:m[3]])
			add(m[1], n)
		}
	case fmtRuby:
		for i := 2; i+2 < len(d); i++ {
			if d[i] == '"' && d[i+1] > 5 && d[i+1] < 0x80 { // a string, its length + 5
				add(i+2, int(d[i+1])-5)
			}
		}
	}
	return out
}

var (
	phpString = regexp.MustCompile(`s:(\d+):"`)
	phpObject = regexp.MustCompile(`O:(\d+):"`)
)

func atoi(b []byte) int {
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' || n > 1<<20 {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// typeNames are the names of the types the object holds, by format: the
// server looks each up to rebuild it.
func typeNames(v value) []span {
	d := v.data
	var out []span
	add := func(start, n int) {
		if n >= 3 && start+n <= len(d) && typeNameChars.Match(d[start:start+n]) {
			out = append(out, span{start, start + n})
		}
	}
	switch v.format {
	case fmtJava:
		for i := 4; i+3 < len(d); i++ {
			if d[i] == 0x72 { // TC_CLASSDESC: the class name
				add(i+3, int(binary.BigEndian.Uint16(d[i+1:])))
			}
		}
	case fmtDotNetBF:
		// After the header: libraries (0x0C: id, name), then the root's
		// class (0x04 or 0x05: id, name).
		i := 17
		for i+6 < len(d) && d[i] == 0x0c && d[i+5] < 0x80 {
			i += 6 + int(d[i+5])
		}
		if i+6 < len(d) && (d[i] == 0x05 || d[i] == 0x04) && d[i+5] < 0x80 {
			add(i+6, int(d[i+5]))
		}
	case fmtPHP:
		for _, m := range phpObject.FindAllSubmatchIndex(d, -1) {
			add(m[1], atoi(d[m[2]:m[3]]))
		}
	case fmtRuby:
		for i := 2; i+3 < len(d); i++ {
			if d[i] == 'o' && d[i+1] == ':' && d[i+2] > 5 && d[i+2] < 0x80 { // an object, its class's symbol
				add(i+3, int(d[i+2])-5)
			}
		}
	case fmtPickle:
		for i := 2; i < len(d); i++ {
			if d[i] == 'c' { // GLOBAL: module\nname\n
				if j := bytes.IndexByte(d[i+1:], '\n'); j > 0 {
					k := i + 1 + j + 1
					if e := bytes.IndexByte(d[k:], '\n'); e > 0 {
						add(k, e)
					}
				}
			}
		}
	case fmtJSONNet, fmtJavaJSON:
		out = append(out, jsonTypeSpans(d)...)
	}
	return out
}

// jsonTypeSpans are the type names in "$type", "@type", and "@class"
// values (Json.NET's "Type, Assembly": the type's own name).
var jsonTypeKey = regexp.MustCompile(`"(?:\$type|@type|@class)"\s*:\s*"([^",]+)`)

func jsonTypeSpans(d []byte) []span {
	var out []span
	for _, m := range jsonTypeKey.FindAllSubmatchIndex(d, -1) {
		name := d[m[2]:m[3]]
		// The last segment of a dotted name: the class itself.
		start := m[2]
		if i := bytes.LastIndexByte(name, '.'); i >= 0 {
			start += i + 1
		}
		if m[3]-start >= 3 {
			out = append(out, span{start, m[3]})
		}
	}
	return out
}

// jsonStrings are a JSON object's string values (not keys, not type
// names), as they appear in the text.
func jsonStrings(d []byte) []string {
	var doc any
	if json.Unmarshal(d, &doc) != nil {
		return nil
	}
	var out []string
	var walk func(any, string)
	walk = func(x any, key string) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				walk(val, k)
			}
		case []any:
			for _, val := range t {
				walk(val, key)
			}
		case string:
			if key != "$type" && key != "@type" && key != "@class" && len(t) >= 3 {
				out = append(out, t)
			}
		}
	}
	walk(doc, "")
	return out
}

// replace returns d with the span's bytes replaced by repl (as long).
func replace(d []byte, s span, repl string) []byte {
	out := append([]byte{}, d[:s.start]...)
	out = append(out, repl...)
	return append(out, d[s.end:]...)
}
