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
