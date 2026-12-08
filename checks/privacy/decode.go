package privacy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// A piece is some text a request carried, and how it was found: where
// (the URL, a header, the body) and the decodings that led to it.
type piece struct {
	where string
	how   []string
	text  string
}

// Bounds on decoding one request.
const (
	maxDepth   = 6
	maxPieces  = 4000
	maxDecoded = 8 << 20
)

type decoder struct {
	out   []piece
	total int
}

func (d *decoder) add(p piece) bool {
	if len(d.out) >= maxPieces || d.total+len(p.text) > maxDecoded {
		return false
	}
	d.total += len(p.text)
	d.out = append(d.out, p)
	return true
}

func with(how []string, step string) []string { return append(append([]string{}, how...), step) }

// pieces decodes what a request carried.
func pieces(u string, headers map[string]string, body []byte) []piece {
	d := &decoder{}
	d.add(piece{where: "URL", text: u})
	if pu, err := url.Parse(u); err == nil {
		d.query(pu.RawQuery, piece{where: "URL"}, 0)
		if pu.Fragment != "" {
			d.text(pu.Fragment, piece{where: "URL fragment"}, 0)
		}
	}
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "user-agent", "accept", "accept-language", "accept-encoding", "content-type", "content-length", "origin", "host":
			continue
		}
		if strings.HasPrefix(strings.ToLower(k), "sec-") {
			continue
		}
		d.text(v, piece{where: "header " + k}, 0)
	}
	if len(body) > 0 {
		d.bytes(body, piece{where: "body"}, 0)
	}
	return d.out
}

// query decodes a query string (or a form body): each value.
func (d *decoder) query(q string, at piece, depth int) {
	vals, err := url.ParseQuery(q)
	if err != nil && len(vals) == 0 {
		return
	}
	for k, vs := range vals {
		for _, v := range vs {
			d.text(v, piece{where: at.where, how: with(at.how, "parameter "+k)}, depth+1)
		}
	}
}

var (
	b64Text  = regexp.MustCompile(`^[A-Za-z0-9+/_-]{16,}={0,2}$`)
	formText = regexp.MustCompile(`^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$`)
)

// text decodes a string: as JSON, a query string, base64, or lz-string.
func (d *decoder) text(s string, at piece, depth int) {
	if s == "" || !d.add(piece{where: at.where, how: at.how, text: s}) || depth >= maxDepth {
		return
	}
	t := strings.TrimSpace(s)
	// A query string or form: its values, each decoded once (decoding the
	// whole first would decode them twice, turning base64's "+" into " ").
	if formText.MatchString(t) && !strings.Contains(t, "://") && !b64Text.MatchString(t) {
		d.query(t, piece{where: at.where, how: at.how}, depth)
		return
	}
	// URL-encoded text (only where something is escaped: otherwise a "+"
	// is a "+", base64's, not a space).
	if strings.Contains(s, "%") {
		if u, err := url.QueryUnescape(s); err == nil && u != s {
			d.text(u, piece{where: at.where, how: with(at.how, "URL-decoded")}, depth+1)
			return
		}
	}
	switch {
	case (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)):
		d.json([]byte(t), at, depth)
		return
	case strings.Contains(t, "\n"):
		for _, line := range strings.Split(t, "\n") {
			if line = strings.TrimSpace(line); line != "" && line != t {
				d.text(line, at, depth+1)
			}
		}
		return
	case strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://"):
		if pu, err := url.Parse(t); err == nil && pu.RawQuery != "" {
			d.query(pu.RawQuery, piece{where: at.where, how: with(at.how, "URL "+pu.Path)}, depth)
		}
		return
	}
	if b64Text.MatchString(t) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(t); err == nil {
				d.bytes(b, piece{where: at.where, how: with(at.how, "base64")}, depth+1)
				break
			}
		}
		if lz, ok := lzBase64(t); ok {
			d.text(lz, piece{where: at.where, how: with(at.how, "lz-string")}, depth+1)
		}
	}
}

// json walks a JSON document's strings (keys name where they were).
func (d *decoder) json(b []byte, at piece, depth int) {
	var doc any
	if json.Unmarshal(b, &doc) != nil {
		return
	}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				walk(x, path+"."+k)
			}
		case []any:
			for _, x := range t {
				walk(x, path+"[]")
			}
		case string:
			d.text(t, piece{where: at.where, how: with(at.how, "JSON "+strings.TrimPrefix(path, "."))}, depth+1)
		}
	}
	walk(doc, "")
}

// bytes decodes binary data: compressed streams anywhere in it (gzip,
// zlib), raw deflate, and text.
func (d *decoder) bytes(b []byte, at piece, depth int) {
	if depth >= maxDepth {
		return
	}
	if utf8.Valid(b) && printable(b) {
		d.text(string(b), at, depth)
	} else if !d.add(piece{where: at.where, how: at.how, text: string(b)}) { // raw: strings in protobuf and the like
		return
	}
	// Compressed streams, at the start or embedded (a Sentry envelope's
	// replay item, a multipart part).
	tried := 0
	for i := 0; i+2 < len(b) && tried < 12; i++ {
		var r io.Reader
		var name string
		switch {
		case b[i] == 0x1f && b[i+1] == 0x8b && b[i+2] == 0x08:
			zr, err := gzip.NewReader(bytes.NewReader(b[i:]))
			if err != nil {
				continue
			}
			zr.Multistream(false)
			r, name = zr, "gzip"
		case b[i] == 0x78 && (b[i+1] == 0x01 || b[i+1] == 0x5e || b[i+1] == 0x9c || b[i+1] == 0xda):
			zr, err := zlib.NewReader(bytes.NewReader(b[i:]))
			if err != nil {
				continue
			}
			r, name = zr, "zlib"
		default:
			continue
		}
		tried++
		out, err := io.ReadAll(io.LimitReader(r, maxDecoded))
		if (err != nil && len(out) == 0) || len(out) == 0 {
			continue
		}
		d.bytes(out, piece{where: at.where, how: with(at.how, name)}, depth+1)
	}
	if tried == 0 && !printable(b) && len(b) > 16 {
		if out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b)), maxDecoded)); err == nil && len(out) > 0 && printable(out) {
			d.bytes(out, piece{where: at.where, how: with(at.how, "deflate")}, depth+1)
		}
	}
}

// printable reports whether b is mostly text.
func printable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := 0
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			n++
		}
	}
	return n*20 < len(b)
}

// lzBase64 decompresses lz-string's compressToBase64 (PostHog's lz64).
func lzBase64(s string) (string, bool) {
	const keys = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	idx := [256]int{}
	for i := range idx {
		idx[i] = -1
	}
	for i := range len(keys) {
		idx[keys[i]] = i
	}
	for i := range len(s) {
		if idx[s[i]] < 0 {
			return "", false
		}
	}
	return lzDecompress(len(s), 32, func(i int) int {
		if i >= len(s) {
			return 0
		}
		return idx[s[i]]
	})
}

func lzDecompress(length, reset int, next func(int) int) (string, bool) {
	if length == 0 {
		return "", false
	}
	dict := [][]uint16{{0}, {1}, {2}}
	enlargeIn, numBits := 4, 3
	val, pos, index := next(0), reset, 1
	read := func(n int) (int, bool) {
		bits, power := 0, 1
		for power != 1<<n {
			resb := val & pos
			pos >>= 1
			if pos == 0 {
				if index > length {
					return 0, false
				}
				pos, val = reset, next(index)
				index++
			}
			if resb > 0 {
				bits |= power
			}
			power <<= 1
		}
		return bits, true
	}
	first, ok := read(2)
	if !ok {
		return "", false
	}
	var c int
	switch first {
	case 0:
		c, ok = read(8)
	case 1:
		c, ok = read(16)
	default:
		return "", false
	}
	if !ok {
		return "", false
	}
	dict = append(dict, []uint16{uint16(c)}) //nolint:gosec // 8 or 16 bits
	w := []uint16{uint16(c)}                 //nolint:gosec // 8 or 16 bits
	result := append([]uint16{}, w...)
	for len(result) < maxDecoded/2 {
		c, ok = read(numBits)
		if !ok {
			return "", false
		}
		switch c {
		case 0, 1:
			bits, ok := read(8 << c)
			if !ok {
				return "", false
			}
			dict = append(dict, []uint16{uint16(bits)}) //nolint:gosec // 8 or 16 bits
			c = len(dict) - 1
			enlargeIn--
		case 2:
			out := string(utf16.Decode(result))
			return out, utf8.ValidString(out) && printable([]byte(out))
		}
		if enlargeIn == 0 {
			enlargeIn = 1 << numBits
			numBits++
		}
		var entry []uint16
		switch {
		case c < len(dict):
			entry = dict[c]
		case c == len(dict):
			entry = append(append([]uint16{}, w...), w[0])
		default:
			return "", false
		}
		result = append(result, entry...)
		dict = append(dict, append(append([]uint16{}, w...), entry[0]))
		enlargeIn--
		w = entry
		if enlargeIn == 0 {
			enlargeIn = 1 << numBits
			numBits++
		}
	}
	return "", false
}
