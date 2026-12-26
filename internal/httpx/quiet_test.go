package httpx

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestQuiet: while a test times the target, no request of the tests beside
// it is under way, its own are, and the others go on afterwards.
func TestQuiet(t *testing.T) {
	t.Parallel()
	var beside atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/beside" {
			beside.Add(1)
			defer beside.Add(-1)
			time.Sleep(15 * time.Millisecond)
			return
		}
		if n := beside.Load(); n > 0 {
			t.Errorf("timed with %d requests beside", n)
		}
		time.Sleep(15 * time.Millisecond)
		if n := beside.Load(); n > 0 {
			t.Errorf("timed with %d requests beside, by its end", n)
		}
	}))
	defer srv.Close()
	c, _ := New(DefaultOptions())
	var stop atomic.Bool
	var after atomic.Int32
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for !stop.Load() {
				_, _ = c.Get(c.Beside(t.Context()), srv.URL+"/beside")
				after.Add(1)
			}
		})
	}
	time.Sleep(40 * time.Millisecond)
	ctx, done := Quiet(c.Beside(t.Context()))
	for range 4 {
		if _, err := c.Get(ctx, srv.URL+"/timed"); err != nil {
			t.Error(err)
		}
	}
	after.Store(0)
	done()
	time.Sleep(80 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
	if after.Load() < 3 {
		t.Error("the tests beside it didn't go on")
	}
}
