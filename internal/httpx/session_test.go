package httpx

import "testing"

func TestMergeCookies(t *testing.T) {
	for _, c := range []struct{ header, extra, want string }{
		{"", "sid=abc; theme=dark", "sid=abc; theme=dark"},
		{"probe=x'", "sid=abc", "probe=x'; sid=abc"},
		{"sid=payload", "sid=abc; theme=dark", "sid=payload; theme=dark"}, // the probe's own cookie wins
	} {
		if got := mergeCookies(c.header, c.extra); got != c.want {
			t.Errorf("mergeCookies(%q, %q) = %q, want %q", c.header, c.extra, got, c.want)
		}
	}
}

func TestRedactCookies(t *testing.T) {
	e := &Exchange{secrets: []string{"pw-secret", "httponly", "secure_httponly", "abc123"}}
	got := e.redactCookies("a=httponly; b=secure_httponly; probe=x'; c=abc123")
	if want := "a=[redacted]; b=[redacted]; probe=x'; c=[redacted]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := e.redact("token secure_httponly here"); got != "token [redacted] here" {
		t.Errorf("longest first: %q", got)
	}
}
