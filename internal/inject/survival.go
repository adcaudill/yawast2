package inject

import (
	"bytes"
	"html"
	"strconv"
	"strings"
)

// Treatment is what an application does to a character between the request
// and the page: what came back where it was reflected.
type Treatment uint8

const (
	Unknown    Treatment = iota // not seen (the reflection was cut short)
	Raw                         // as sent
	Entity                      // an HTML character reference (&lt; &#39;)
	URLEncoded                  // percent-encoded (%3C)
	Escaped                     // backslash-escaped (\' \x3c <)
	Removed                     // gone
	Changed                     // something else (double encoding, a replacement)
)

func (t Treatment) String() string {
	return [...]string{"unknown", "raw", "encoded", "url-encoded", "escaped", "removed", "changed"}[t]
}

// ProbeChars are the characters the probe sends: markup, quotes, script,
// template, and CSS syntax.
var ProbeChars = []byte{'<', '>', '"', '\'', '`', '/', '\\', '(', ')', '{', '}', '[', ']', ';', '=', ':', ' ', '$', '#', '%', '@', '*'}

// Probe is a character-survival probe: a marker, then each of ProbeChars
// followed by a marker of its own. Every character follows the first
// marker, so the page's parser still finds the marker where a plain value
// would be; the bytes between markers show what became of each character
// at that spot.
type Probe struct {
	Canary  string
	chars   []byte
	markers []string
}

// ShortProbeChars are the characters that matter most for markup and
// script, for a field too short for the whole probe (about 80 bytes
// instead of 165).
var ShortProbeChars = []byte{'<', '>', '"', '\'', '`', '/', '\\', '(', ';', '='}

// NewProbe makes a probe of ProbeChars with fresh markers.
func NewProbe() Probe { return NewProbeOf(ProbeChars) }

// NewProbeOf makes a probe of chars; the rest are unknown to it.
func NewProbeOf(chars []byte) Probe {
	p := Probe{Canary: Token(10), chars: chars}
	seen := map[string]bool{}
	for len(p.markers) < len(chars) {
		m := "yx" + Letters(4)
		if !seen[m] {
			seen[m] = true
			p.markers = append(p.markers, m)
		}
	}
	return p
}

// Marker returns the marker the probe sends right after c ("" if c isn't
// probed): after '<', it's the name of the element a page that keeps '<'
// gets.
func (p Probe) Marker(c byte) string {
	for i, pc := range p.chars {
		if pc == c {
			return p.markers[i]
		}
	}
	return ""
}

// Payload is the value to send.
func (p Probe) Payload() string {
	var b strings.Builder
	b.WriteString(p.Canary)
	for i, c := range p.chars {
		b.WriteByte(c)
		b.WriteString(p.markers[i])
	}
	return b.String()
}

// Survival is what became of each probe character at one reflection.
type Survival map[byte]Treatment

// Read returns the treatments at the reflection whose canary starts at
// offset in body.
func (p Probe) Read(body []byte, offset int) Survival {
	s := Survival{}
	pos := offset + len(p.Canary)
	for i, c := range p.chars {
		if pos > len(body) {
			break
		}
		end := min(len(body), pos+64)
		j := bytes.Index(body[pos:end], []byte(p.markers[i]))
		if j < 0 {
			break // cut short, or the markers are mangled: the rest is unknown
		}
		s[c] = classify(c, body[pos:pos+j])
		pos += j + len(p.markers[i])
	}
	return s
}

// Offsets returns where the canary is in body, in order.
func (p Probe) Offsets(body []byte) []int {
	var out []int
	for i := 0; ; {
		j := bytes.Index(body[i:], []byte(p.Canary))
		if j < 0 {
			return out
		}
		out = append(out, i+j)
		i += j + len(p.Canary)
	}
}

// classify names what seg, found where c was sent, is.
func classify(c byte, seg []byte) Treatment {
	s := string(seg)
	switch {
	case s == string(c):
		return Raw
	case s == "":
		return Removed
	case strings.HasPrefix(s, "&") && strings.HasSuffix(s, ";") && html.UnescapeString(s) == string(c):
		return Entity
	case (c == ' ' && s == "+") || (len(s) == 3 && s[0] == '%' && hexIs(s[1:], c)):
		return URLEncoded
	case s == `\`+string(c):
		return Escaped
	case len(s) == 4 && strings.HasPrefix(s, `\x`) && hexIs(s[2:], c),
		len(s) == 6 && strings.HasPrefix(strings.ToLower(s), `\u00`) && hexIs(s[4:], c):
		return Escaped
	}
	return Changed
}

func hexIs(h string, c byte) bool {
	n, err := strconv.ParseUint(h, 16, 8)
	return err == nil && byte(n) == c
}

// Known reports whether the probe saw c here.
func (s Survival) Known(c byte) bool { return s != nil && s[c] != Unknown }

// Allows reports whether each of cs arrives in one of the treatments ok
// (Raw when ok is empty); characters the probe didn't see are allowed (an
// unknown is never a reason to skip).
func (s Survival) Allows(cs string, ok ...Treatment) bool {
	if len(ok) == 0 {
		ok = []Treatment{Raw}
	}
	for i := 0; i < len(cs); i++ {
		t := s[cs[i]]
		if t == Unknown {
			continue
		}
		good := false
		for _, o := range ok {
			good = good || t == o
		}
		if !good {
			return false
		}
	}
	return true
}

// Summary describes the treatments of the characters that matter most, for
// evidence: `< encoded, > encoded, " raw, ' raw`.
func (s Survival) Summary() string {
	var parts []string
	for _, c := range []byte{'<', '>', '"', '\'', '`', '\\', '/', '(', ';', '{', '}', '='} {
		if t, ok := s[c]; ok && t != Unknown {
			name := string(c)
			parts = append(parts, name+" "+t.String())
		}
	}
	return strings.Join(parts, ", ")
}
