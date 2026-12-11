package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
