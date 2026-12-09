package inject

import (
	"html"
	"net/url"
	"strings"
	"testing"
)

// TestProbeRead reads what common escaping functions do to the probe.
func TestProbeRead(t *testing.T) {
	p := NewProbe()
	payload := p.Payload()
	jsQuotes := strings.NewReplacer(`'`, `\'`, `"`, `\"`)
	for _, tt := range []struct {
		name string
		page string
		want map[byte]Treatment
	}{
		{"raw", payload, map[byte]Treatment{'<': Raw, '"': Raw, '\'': Raw, '\\': Raw, ' ': Raw}},
		{"html.EscapeString", html.EscapeString(payload), map[byte]Treatment{'<': Entity, '>': Entity, '"': Entity, '\'': Entity, '/': Raw, '{': Raw}},
		{"quotes escaped", jsQuotes.Replace(payload), map[byte]Treatment{'\'': Escaped, '"': Escaped, '\\': Raw, '<': Raw}},
		{"angle brackets stripped", strings.NewReplacer("<", "", ">", "").Replace(payload), map[byte]Treatment{'<': Removed, '>': Removed, '"': Raw}},
		{"url-encoded", url.QueryEscape(payload), map[byte]Treatment{'<': URLEncoded, ' ': URLEncoded, '"': URLEncoded}},
		{"unicode-escaped", strings.NewReplacer("<", `\`+"u003c", ">", `\`+"u003e").Replace(payload), map[byte]Treatment{'<': Escaped, '>': Escaped}},
		{"double-encoded", strings.ReplaceAll(html.EscapeString(payload), "&", "&amp;"), map[byte]Treatment{'<': Changed}},
	} {
		body := []byte("<p>before " + tt.page + " after</p>")
		offs := p.Offsets(body)
		if len(offs) != 1 {
			t.Fatalf("%s: %d reflections", tt.name, len(offs))
		}
		s := p.Read(body, offs[0])
		for c, w := range tt.want {
			if s[c] != w {
				t.Errorf("%s: %q is %s, want %s (%s)", tt.name, c, s[c], w, s.Summary())
			}
		}
	}
}

// TestProbeCutShort: a reflection cut off part way leaves the rest unknown,
// and unknowns never rule a payload out.
func TestProbeCutShort(t *testing.T) {
	p := NewProbe()
	payload := p.Payload()
	body := []byte(payload[:len(p.Canary)+12])
	s := p.Read(body, 0)
	if s['<'] != Raw || s.Known('*') {
		t.Errorf("%s", s.Summary())
	}
	if !s.Allows("*{") {
		t.Error("unknown characters rule a payload out")
	}
	if s2 := (Survival{'<': Entity}); s2.Allows("<") || !s2.Allows("<", Raw, Entity) {
		t.Error("Allows")
	}
}
