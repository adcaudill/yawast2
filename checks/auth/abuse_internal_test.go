package auth

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestSwapPassword(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ body, old, new, want string }{
		{"email=a%40b.test&password=Yw7%21abc", "Yw7!abc", "Qk4@xyz", "email=a%40b.test&password=Qk4%40xyz"},
		{`{"email":"a@b.test","password":"Yw7!abc"}`, "Yw7!abc", "Qk4@xyz", `{"email":"a@b.test","password":"Qk4@xyz"}`},
		{"password=pw1&password2=pw1", "pw1", "pw2", "password=pw2&password2=pw2"},
		{"password=hashed", "Yw7!abc", "x", ""},
	} {
		got := swapPassword([]byte(c.body), c.old, c.new)
		if string(got) != c.want || (c.want == "" && got != nil) {
			t.Errorf("swapPassword(%q) = %q, want %q", c.body, got, c.want)
		}
	}
}

func exchange(status int, location, body string) *httpx.Exchange {
	u, _ := url.Parse("http://site.test/login")
	h := http.Header{}
	if location != "" {
		h.Set("Location", location)
	}
	return &httpx.Exchange{Request: &http.Request{URL: u}, Response: &http.Response{StatusCode: status, Header: h}, Body: []byte(body)}
}

func TestLockShape(t *testing.T) {
	t.Parallel()
	wrong := lockShape(exchange(200, "", "<p>Wrong email or password.</p><form></form>"))
	if wrong != lockShape(exchange(200, "", "<p>Wrong email or password.</p><form><input value=other></form>")) {
		t.Error("two wrong-password pages differ")
	}
	for _, locked := range []*httpx.Exchange{
		exchange(200, "", "<p>Too many failed attempts. Try again later.</p>"),
		exchange(429, "", "slow down"),
		exchange(302, "/locked?until=5", ""),
	} {
		if lockShape(locked) == wrong {
			t.Errorf("a locked answer (%d) looks like a wrong password", locked.Response.StatusCode)
		}
	}
}

func TestResetShape(t *testing.T) {
	t.Parallel()
	used := resetShape(exchange(200, "", "<p>This link is invalid or has expired.</p>"))
	if resetShape(exchange(303, "/login?reset=1", "")) == used || resetShape(exchange(200, "", "<p>Your password was changed.</p>")) == used {
		t.Error("a password set looks like a refused link")
	}
	if resetShape(exchange(200, "", "<p>That reset link has already been used.</p>")) != used {
		t.Error("two refused links differ")
	}
}
