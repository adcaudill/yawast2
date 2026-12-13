package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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

func TestWithSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "cookie=%q auth=%q", r.Header.Get("Cookie"), r.Header.Get("Authorization")) //nolint:gosec // a test echo server
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Cookie: "sid=first-secret", Headers: http.Header{"Authorization": {"Bearer first-token"}},
		Secrets: []string{"first-secret", "first-token"}})
	ctx := context.Background()

	ex, err := c.Get(WithSession(ctx, &Session{Cookie: "sid=second-secret", Secrets: []string{"second-secret"}}), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(ex.Body); got != `cookie="sid=second-secret" auth=""` {
		t.Errorf("override: %s", got)
	}
	if body := ex.Evidence().Response.Body; strings.Contains(body, "second-secret") {
		t.Errorf("the override's secrets are not redacted: %s", body)
	}
	if ex, _ = c.Get(WithSession(ctx, nil), srv.URL); string(ex.Body) != `cookie="" auth=""` {
		t.Errorf("no session: %s", ex.Body)
	}
	if ex, _ = c.Get(ctx, srv.URL); string(ex.Body) != `cookie="sid=first-secret" auth="Bearer first-token"` {
		t.Errorf("client session: %s", ex.Body)
	}
}

func TestAnonymous(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer srv.Close()
	opts := DefaultOptions()
	opts.Cookie = "given=cookie-value-123"
	opts.Headers = http.Header{"Authorization": {"Bearer token-value-123"}, "X-Team": {"blue"}}
	c, _ := New(opts)
	c.SetSession(&Session{Cookie: "sid=session-value-123"})
	req, _ := http.NewRequestWithContext(Anonymous(context.Background()), http.MethodGet, srv.URL, nil)
	req.Header.Set("Cookie", "own=1")
	if _, err := c.Do(req); err != nil {
		t.Fatal(err)
	}
	if got.Get("Cookie") != "own=1" || got.Get("Authorization") != "" || got.Get("X-Team") != "blue" {
		t.Errorf("headers %v", got)
	}
}

// TestRefusedOwnCredentials: a refusal of a request sent with another
// session, or none, isn't kept; the scan's own is.
func TestRefusedOwnCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "sid=admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/locked" {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Cookie: "sid=admin"})
	ctx := context.Background()
	_, _ = c.Get(WithSession(ctx, &Session{Cookie: "sid=user"}), srv.URL+"/admin")
	_, _ = c.Get(Anonymous(ctx), srv.URL+"/admin2")
	_, _ = c.Get(ctx, srv.URL+"/locked")
	var got []string
	for _, ex := range c.Refused() {
		got = append(got, ex.Request.URL.Path)
	}
	if len(got) != 1 || got[0] != "/locked" {
		t.Errorf("refused: %v", got)
	}
}

// A session goes only to the hosts it may: a request elsewhere (a script
// on a CDN) is sent without it, and its secrets are still redacted.
func TestSessionSendsTo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "cookie=%q auth=%q echo=%s", r.Header.Get("Cookie"), r.Header.Get("Authorization"), r.URL.Query().Get("e")) //nolint:gosec // a test echo server
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	session := &Session{Cookie: "sid=only-here-secret", Headers: http.Header{"Authorization": {"Bearer only-here-token"}},
		Secrets: []string{"only-here-secret", "only-here-token"}}
	for _, tt := range []struct {
		host string
		sent bool
	}{{"127.0.0.1", true}, {"cdn.example.net", false}} {
		session.SendsTo = func(h string) bool { return h == tt.host }
		c.SetSession(session)
		ex, err := c.Get(context.Background(), srv.URL+"/?e=only-here-secret")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(ex.Body), "Bearer only-here-token"); got != tt.sent {
			t.Errorf("SendsTo %s: sent = %v: %s", tt.host, got, ex.Body)
		}
		if body := ex.Evidence().Response.Body; strings.Contains(body, "only-here-secret") {
			t.Errorf("SendsTo %s: not redacted: %s", tt.host, body)
		}
	}
}

// Once the scan has a session, the refusals it got before (fetching the
// target before signing in) aren't refusals of its credentials.
func TestRefusedBeforeSignIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" || r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Get(ctx, srv.URL+"/app/"); err != nil {
		t.Fatal(err)
	}
	if len(c.Refused()) != 1 {
		t.Fatalf("signed out: %d refusals", len(c.Refused()))
	}
	c.SetSession(&Session{Headers: http.Header{"Authorization": {"Bearer t"}}})
	if n := len(c.Refused()); n != 0 {
		t.Fatalf("the refusal from before signing in is still listed (%d)", n)
	}
	for _, p := range []string{"/app/", "/admin"} {
		if _, err := c.Get(ctx, srv.URL+p); err != nil {
			t.Fatal(err)
		}
	}
	if r := c.Refused(); len(r) != 1 || r[0].Request.URL.Path != "/admin" {
		t.Fatalf("signed in: %d refusals", len(r))
	}
}
