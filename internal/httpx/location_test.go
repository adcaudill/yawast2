package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestUnparsedLocation: a redirect to a Location that isn't a URL is
// answered, with its Location, not failed.
func TestUnparsedLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://127.0.0.1:9006"+r.URL.Query().Get("r"))
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	for _, follow := range []bool{false, true} {
		c, _ := New(Options{FollowRedirects: follow})
		ex, err := c.Get(context.Background(), srv.URL+"/?r=ywabc")
		if err != nil {
			t.Fatalf("follow %v: %v", follow, err)
		}
		if ex.Response.StatusCode != http.StatusFound || ex.Response.Header.Get("Location") != "http://127.0.0.1:9006ywabc" ||
			ex.Response.Header.Get(setAsideLocation) != "" {
			t.Errorf("follow %v: %d %v", follow, ex.Response.StatusCode, ex.Response.Header)
		}
		if c.FailedCount() != 0 {
			t.Errorf("follow %v: counted a failure", follow)
		}
	}
}
