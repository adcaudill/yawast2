package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// dropFirst closes the connection on the first n requests without an
// answer, as a busy or flaky server might.
func dropFirst(n int32, seen *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if seen.Add(1) <= n {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
}

func TestRetryAfterDroppedConnection(t *testing.T) {
	t.Parallel()
	var seen atomic.Int32
	srv := httptest.NewServer(dropFirst(2, &seen))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	ex, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil || string(ex.Body) != "ok" {
		t.Fatalf("GET: %v %v", ex, err)
	}
	if c.FailedCount() != 0 {
		t.Errorf("failed = %d", c.FailedCount())
	}

	// A POST that may have reached the server is not sent again, and a
	// request that still fails is counted.
	seen.Store(0)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/", strings.NewReader("x=1"))
	if _, err := c.Do(req); err == nil {
		t.Error("POST: want an error")
	}
	if seen.Load() != 1 || c.FailedCount() != 1 {
		t.Errorf("POST sent %d times, failed = %d", seen.Load(), c.FailedCount())
	}
}

func TestAddressesPinIPv4First(t *testing.T) {
	t.Parallel()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	addrs, pinned := c.Addresses(context.Background(), "localhost")
	if len(addrs) == 0 || pinned != addrs[0] {
		t.Fatalf("%v %q", addrs, pinned)
	}
	if pinned != "127.0.0.1" {
		t.Errorf("pinned %q, want IPv4 first: %v", pinned, addrs)
	}
	if again, p := c.Addresses(context.Background(), "LOCALHOST"); p != pinned || len(again) != len(addrs) {
		t.Errorf("not cached: %v %q", again, p)
	}
}
