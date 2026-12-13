package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestScope(t *testing.T) {
	t.Parallel()
	s, err := NewScope("www.example.com", []string{"/api/", "/shop/"}, []string{"/api/admin/", `re:[?&]action=delete\b`})
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		"https://www.example.com/api/items":                true,
		"https://www.example.com/shop/":                    true,
		"https://www.example.com/":                         false, // not included
		"https://www.example.com/api/admin/users":          false, // excluded
		"https://www.example.com/api/items?action=delete":  false,
		"https://cdn.example.com/about":                    false, // the same site
		"https://ocsp.ca.example.net/":                     true,  // another site: not limited
		"https://www.example.com/api/items?action=deleted": true,
	} {
		u, _ := url.Parse(raw)
		if got := s.Allows(u); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
	if s, _ := NewScope("example.com", nil, nil); s != nil {
		t.Error("a scope without patterns")
	}
	if _, err := NewScope("example.com", nil, []string{"re:("}); err == nil {
		t.Error("bad regular expression accepted")
	}

	// The client refuses, counts, and never sends.
	opts := DefaultOptions()
	opts.Scope, _ = NewScope("127.0.0.1", nil, []string{"/private/"})
	c, _ := New(opts)
	if _, err := c.Get(context.Background(), "http://127.0.0.1:1/private/x"); !errors.Is(err, ErrOutOfScope) || c.OutOfScopeCount() != 1 || c.RequestCount() != 0 {
		t.Errorf("err %v, out of scope %d, sent %d", err, c.OutOfScopeCount(), c.RequestCount())
	}
}

// TestSignsOut: a sign-out request is never sent with the scan's session;
// with a session of its own (WithSession), or before signing in, it is.
func TestSignsOut(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout.php" {
			hits.Add(1)
		}
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.SignsOut = func(_ string, u *url.URL) bool { return u.Path == "/logout.php" }
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	get := func(ctx context.Context) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/logout.php", nil)
		_, err := c.Do(req)
		return err
	}
	if err := get(context.Background()); err != nil || hits.Load() != 1 {
		t.Fatalf("before signing in: %v, %d", err, hits.Load())
	}
	c.SetSession(&Session{Cookie: "sid=1"})
	if err := get(context.Background()); !errors.Is(err, ErrSignsOut) || hits.Load() != 1 {
		t.Errorf("signed in: %v, %d hits", err, hits.Load())
	}
	if err := get(WithSession(context.Background(), &Session{Cookie: "sid=2"})); err != nil || hits.Load() != 2 {
		t.Errorf("a session of its own: %v, %d hits", err, hits.Load())
	}
}
