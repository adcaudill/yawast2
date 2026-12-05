package httpx

import (
	"context"
	"errors"
	"net/url"
	"testing"
)

func TestScope(t *testing.T) {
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
