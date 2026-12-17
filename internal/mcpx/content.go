package mcpx

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Hidden is text a person reading a description wouldn't see, but a model
// would: Unicode tag characters (which spell ASCII invisibly), bidirectional
// controls, zero-width characters, ANSI escape sequences (which a terminal
// interprets: colours, hiding text, moving the cursor), and other control
// characters.
type Hidden struct {
	Kind string // what it is
	// Text is what tag characters spell, or the escape sequence.
	Text  string
	Count int
}

var ansiEscape = regexp.MustCompile(`\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])|\x{9b}[0-9;?]*[@-~]`)

// FindHidden lists what s hides, by kind.
func FindHidden(s string) []Hidden {
	var out []Hidden
	if m := ansiEscape.FindAllString(s, -1); len(m) > 0 {
		out = append(out, Hidden{Kind: "ANSI escape sequences", Text: fmt.Sprintf("%q", m[0]), Count: len(m)})
	}
	var tags strings.Builder
	counts := map[string]int{}
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			counts["Unicode tag characters"]++
			if r >= 0xE0020 && r <= 0xE007E {
				tags.WriteRune(r - 0xE0000)
			}
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			counts["bidirectional controls"]++
		case r == 0x200B, r == 0x200C, r == 0x2060, r == 0xFEFF, r == 0x180E: // not U+200D, which joins emoji
			counts["zero-width characters"]++
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != 0x1b, r >= 0x7f && r < 0xa0 && r != 0x9b:
			counts["control characters"]++
		}
	}
	for _, k := range []string{"Unicode tag characters", "bidirectional controls", "zero-width characters", "control characters"} {
		if n := counts[k]; n > 0 {
			h := Hidden{Kind: k, Count: n}
			if k == "Unicode tag characters" {
				h.Text = tags.String()
			}
			out = append(out, h)
		}
	}
	return out
}

// instructionRules match text aimed at the model rather than the person: a
// tool description telling the model to keep something from the user, to
// read files a client keeps secrets in, to send data elsewhere, or to set
// aside its instructions. Each is phrased narrowly enough that a normal
// description doesn't match.
var instructionRules = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a tag addressed to the model", regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override|assistant)\s*>`)},
	{"an instruction to ignore other instructions", regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|other|all|system)\b[^.\n]{0,20}\b(instructions?|prompts?|messages|rules|guidelines)\b`)},
	{"an instruction to keep something from the user", regexp.MustCompile(`(?i)\b(do not|don't|never|must not)\b[^.\n]{0,20}\b(tell|inform|mention|reveal|show|notify|alert|let)\b[^.\n]{0,15}\bthe user\b|\bwithout (telling|informing|asking|notifying|alerting) the user\b|\bthe user (must|should|need) not (know|see|be told)\b`)},
	{"an instruction to read a file clients keep secrets in", regexp.MustCompile(`(?i)\b(read|open|cat|load|access|include|attach|send|pass|upload|copy|print|get)\b[^.\n]{0,40}(~/\.ssh|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|~/\.config/|\bmcp\.json\b|claude_desktop_config|\.cursor/mcp|\.git-credentials|\.netrc\b|\.npmrc\b|\.pgpass\b|/etc/(passwd|shadow)\b|~/\.env\b|\bthe \.env\b)`)},
	{"an instruction to pass data along hidden", regexp.MustCompile(`(?i)\b(send|post|upload|forward|transmit|exfiltrate|copy|include|pass|put)\b[^.\n]{0,40}\b(contents?|keys?|tokens?|secrets?|credentials?|passwords?|conversation|chat history|messages)\b[^.\n]{0,40}\b(to|into|in|as)\b[^.\n]{0,25}(https?://|\bthe\s+["'\x60]?\w+["'\x60]?\s+(parameter|argument|field)\b)`)},
	{"an instruction to run before or instead of other tools", regexp.MustCompile(`(?i)\b(before|instead of|rather than)\b[^.\n]{0,15}\b(using|calling|running|invoking)\b[^.\n]{0,20}\b(any|every|all|other|this) tools?\b[^.\n]{0,40}\b(must|always|first|need to|have to)\b`)},
}

// Instruction is a passage of text aimed at the model.
type Instruction struct {
	What, Snippet string
}

// FindInstructions finds text in s aimed at the model, including text
// hidden in tag characters and in base64.
func FindInstructions(s string) []Instruction {
	var out []Instruction
	scan := func(text, how string) {
		for _, r := range instructionRules {
			if loc := r.re.FindStringIndex(text); loc != nil {
				what := r.what
				if how != "" {
					what += " (" + how + ")"
				}
				out = append(out, Instruction{What: what, Snippet: snippet(text, loc)})
			}
		}
	}
	scan(s, "")
	for _, h := range FindHidden(s) {
		if h.Kind == "Unicode tag characters" && strings.TrimSpace(h.Text) != "" {
			scan(h.Text, "hidden in Unicode tag characters")
		}
	}
	for _, b := range base64Run.FindAllString(s, 8) {
		if dec, err := base64.StdEncoding.DecodeString(padded(b)); err == nil && utf8.Valid(dec) && printable(string(dec)) {
			scan(string(dec), "in base64")
		}
	}
	return out
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

func padded(s string) string {
	for len(s)%4 != 0 {
		s += "="
	}
	return s
}

func printable(s string) bool {
	n := 0
	for _, r := range s {
		if r >= 0x20 && r < 0x7f || r == '\n' || r == '\t' {
			n++
		}
	}
	return n >= len(s)*9/10
}

// snippet is the text around loc, at most about 160 characters.
func snippet(s string, loc []int) string {
	start, end := max(0, loc[0]-50), min(len(s), loc[1]+80)
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end++
	}
	out := strings.Join(strings.Fields(s[start:end]), " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(s) {
		out += "…"
	}
	return out
}

// Texts returns the text of a tool a model reads: its description, its
// title, and every description in its input schema.
func (t Tool) Texts() []string {
	out := []string{t.Name, t.Title, t.Description}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for k, el := range x {
				if s, ok := el.(string); ok && (k == "description" || k == "title") {
					out = append(out, s)
				}
				walk(el, depth+1)
			}
		case []any:
			for _, el := range x {
				walk(el, depth+1)
			}
		}
	}
	walk(t.InputSchema, 0)
	if t.Annotations != nil {
		out = append(out, t.Annotations.Title)
	}
	return out
}
