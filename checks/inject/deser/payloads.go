package deser

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
)

// Harmless code, in the formats that run code as they load: it computes a
// marker that only running it produces, or waits, and changes nothing.

// pickleUnicode is BINUNICODE: 'X', a 4-byte length, the text.
func pickleUnicode(s string) []byte {
	b := []byte{'X', 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[1:], uint32(len(s))) //nolint:gosec // a short marker
	return append(b, s...)
}

// pickleUpper replaces the string at s (its opcode and length too) with a
// call computing str.upper(marker): getattr(str, "upper")(marker), from
// opcodes every pickle protocol has. A protocol 4 frame's length grows to
// match.
func pickleUpper(d []byte, s span, marker string) []byte {
	opStart := s.start - 5 // BINUNICODE
	if s.start >= 2 && d[s.start-2] == 0x8c && int(d[s.start-1]) == s.end-s.start {
		opStart = s.start - 2 // SHORT_BINUNICODE
	}
	var call bytes.Buffer
	call.WriteString("cbuiltins\ngetattr\n")
	call.WriteString("cbuiltins\nstr\n")
	call.Write(pickleUnicode("upper"))
	call.WriteString("\x86R") // TUPLE2, REDUCE: getattr(str, "upper")
	call.Write(pickleUnicode(marker))
	call.WriteString("\x85R") // TUPLE1, REDUCE: (...)(marker)
	out := append([]byte{}, d[:opStart]...)
	out = append(out, call.Bytes()...)
	out = append(out, d[s.end:]...)
	growFrame(out, call.Len()-(s.end-opStart))
	return out
}

// growFrame adjusts the length of a protocol 4 frame (PROTO, then FRAME and
// its 8-byte length) by delta.
func growFrame(d []byte, delta int) {
	if len(d) > 11 && d[0] == 0x80 && d[2] == 0x95 {
		n := int64(binary.LittleEndian.Uint64(d[3:])) + int64(delta) //nolint:gosec // a frame length
		binary.LittleEndian.PutUint64(d[3:], uint64(n))              //nolint:gosec // a frame length
	}
}

// pickleSleep inserts time.sleep(secs), its result discarded, after the
// protocol opcode: the original object loads as before, later.
func pickleSleep(d []byte, secs int) []byte {
	if len(d) < 2 || d[0] != 0x80 {
		return nil
	}
	op := []byte("ctime\nsleep\nK")
	op = append(op, byte(min(max(secs, 0), 255)), 0x85, 'R', '0') // BININT1 (clamped), TUPLE1, REDUCE, POP
	out := append([]byte{}, d[:2]...)
	out = append(out, op...)
	return append(out, d[2:]...)
}

// nodeIIFE replaces the JSON string value s with node-serialize's function
// marker and a function called as it loads, returning "yw" and a sum.
func nodeIIFE(d []byte, s string, a, b int) []byte {
	enc, _ := json.Marshal(s)
	fn, _ := json.Marshal(fmt.Sprintf("_$$ND_FUNC$$_function(){return 'yw'+(%d+%d)}()", a, b))
	return bytes.Replace(d, enc, fn, 1)
}

// jsonReplace replaces the JSON string value s with repl.
func jsonReplace(d []byte, s, repl string) []byte {
	from, _ := json.Marshal(s)
	to, _ := json.Marshal(repl)
	return bytes.Replace(d, from, to, 1)
}

// sameLength is a random name as long as s: "yw" and letters.
func sameLength(s string, letters func(int) string) string {
	if len(s) <= 2 {
		return ""
	}
	return "yw" + strings.ToLower(letters(len(s)-2))
}
