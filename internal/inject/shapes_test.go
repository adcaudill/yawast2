package inject

import (
	"net/url"
	"testing"
)

func TestShapes(t *testing.T) {
	pt := func(name, value string) Point {
		u, _ := url.Parse("http://x.test/")
		return Point{URL: u, Name: name, Value: value}
	}
	for _, c := range []struct {
		name, value     string
		path, validated bool
	}{
		{"page", "about", true, false},
		{"q", "report.pdf", true, true},
		{"x", "../etc", true, false},
		{"id", "5", false, false},
		{"lang", "en", true, false},
		{"locale", "en", true, false}, // ColdFusion's enter.cfm, CVE-2010-2861
		{"number", "555-0100", false, true},
		{"text", `"hello"`, false, true},
		{"count", "12", false, false},
		{"email", "", false, true},
		{"contact", "a@b.example", false, true},
		{"next", "https://x.test/a", true, true},
		{"status", "active", false, false},
		{"username", "alice", false, true},
	} {
		p := pt(c.name, c.value)
		if got := LooksLikePath(p); got != c.path {
			t.Errorf("LooksLikePath(%s=%s) = %v", c.name, c.value, got)
		}
		if got := LooksValidated(p); got != c.validated {
			t.Errorf("LooksValidated(%s=%s) = %v", c.name, c.value, got)
		}
	}
}

func TestWinINI(t *testing.T) {
	for s, want := range map[string]bool{
		"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n": true,
		"<pre>[fonts]\n</pre>":                            true,
		`{"x":"; for 16-bit app support\r\n[fonts]\r\n"}`: true,
		`<input name="file_push[files][]" type="file">`:   false,
		`params[:file_push][:files]`:                      false,
		"<span>Upload [files] here</span>":                false,
	} {
		if got := WinINI.MatchString(s); got != want {
			t.Errorf("WinINI(%q) = %v", s, got)
		}
	}
}
