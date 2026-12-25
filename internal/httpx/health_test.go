package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// TestTargetDown: a target that stops answering (connections dropped) is
// found down after a run of failures, and requests fail at once without
// being sent, until it answers again.
func TestTargetDown(t *testing.T) {
	defer func(a int64, r time.Duration) { downAfter, recheckEvery = a, r }(downAfter, recheckEvery)
	downAfter, recheckEvery = 5, 200*time.Millisecond
	var dead atomic.Bool
	var reached atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		if dead.Load() {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c, err := New(Options{HealthURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Get(ctx, srv.URL+"/a"); err != nil {
		t.Fatal(err)
	}
	dead.Store(true)
	for range 8 {
		_, _ = c.Get(ctx, srv.URL+"/b")
	}
	before := reached.Load()
	if _, err := c.Get(ctx, srv.URL+"/c"); !errors.Is(err, ErrTargetDown) {
		t.Fatalf("err %v", err)
	}
	if reached.Load() != before {
		t.Error("a request was sent to a target found down")
	}
	h, ok := c.TargetHealth()
	if !ok || !h.Down || h.Held == 0 {
		t.Fatalf("health: %+v %v", h, ok)
	}
	dead.Store(false)
	time.Sleep(250 * time.Millisecond)
	if _, err := c.Get(ctx, srv.URL+"/d"); err != nil {
		t.Fatalf("after it answered again: %v", err)
	}
	if h, _ := c.TargetHealth(); h.Down || h.Restored != 1 {
		t.Errorf("health after: %+v", h)
	}
}

// TestSlowRoute: an address that takes very long time after time is given
// up on; one slow now and then isn't, nor any while the whole target is.
func TestSlowRoute(t *testing.T) {
	c := newTestClient(t)
	ctx := context.Background()
	long := slowSpent / time.Duration(slowRun) * 2
	for range slowRun {
		c.noteSlow(ctx, "GET /delays", long)
		c.noteSlow(ctx, "GET /delays", time.Second)
		c.noteSlow(ctx, "GET /loop", long)
	}
	if c.slow.hold("GET /delays") || !c.slow.hold("GET /loop") {
		t.Errorf("given up: %v", c.SlowRoutes())
	}
	// One that waits for a slower one isn't blamed.
	c = newTestClient(t)
	c.noteSlow(ctx, "GET /loop", long)
	for range slowRun - 1 {
		c.noteSlow(ctx, "GET /waits", long)
		c.noteSlow(ctx, "GET /loop", long)
	}
	c.noteSlow(ctx, "GET /waits", long)
	if got := c.SlowRoutes(); len(got) != 1 || c.slow.hold("GET /waits") {
		t.Errorf("given up: %v", got)
	}
	if _, err := c.Get(ctx, "http://127.0.0.1:1/loop"); !errors.Is(err, ErrTooSlow) {
		t.Errorf("sent: %v", err)
	}
	u, _ := url.Parse("http://127.0.0.1:1/loop")
	if _, ok := c.RouteReadyAt(http.MethodGet, u); ok {
		t.Error("the address is said to answer")
	}
}

func newTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return c
}
