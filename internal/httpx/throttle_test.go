package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// TestThrottleAdapts: a target that answers 20 requests a second, and
// refuses the rest with a 429 and Retry-After, gets every request answered
// (none is handed to a check as its 429): the client pauses, slows down,
// and asks again.
func TestThrottleAdapts(t *testing.T) {
	t.Parallel()
	lim := rate.NewLimiter(20, 5)
	var refused, served atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !lim.Allow() {
			refused.Add(1)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		served.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var bad atomic.Int64
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				ex, err := c.Get(context.Background(), srv.URL+"/")
				if err != nil || ex.Response.StatusCode != http.StatusOK {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d requests not answered", bad.Load())
	}
	th, ok := c.Throttled()
	if !ok || th.Refused == 0 || th.GaveUp != 0 || th.Slowest <= 0 {
		t.Errorf("throttling %+v %v (refused by the server: %d)", th, ok, refused.Load())
	}
	if served.Load() != 120 {
		t.Errorf("served %d, want 120", served.Load())
	}
}

// TestThrottleGivesUp: a target that refuses everything gets each request
// a few more times, then the check gets ErrThrottled, not the 429.
func TestThrottleGivesUp(t *testing.T) {
	defer func(p time.Duration, r float64) { defaultPause, minRate = p, r }(defaultPause, minRate)
	defaultPause, minRate = 10*time.Millisecond, 100
	var reached atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), srv.URL+"/"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("err %v", err)
	}
	// Refusals that lowered the rate don't count; at the floor, each does.
	if n := reached.Load(); n < int64(throttleRetries+1) || n > int64(maxThrottleTries) {
		t.Errorf("sent %d times, want %d to %d", n, throttleRetries+1, maxThrottleTries)
	}
	if th, _ := c.Throttled(); th.GaveUp != 1 {
		t.Errorf("gave up %d", th.GaveUp)
	}
}

// TestNotThrottled: a 503 without Retry-After is the server's error, not a
// limit, and is answered as it is.
func TestNotThrottled(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c, _ := New(Options{})
	ex, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil || ex.Response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("%v %v", ex, err)
	}
	if _, ok := c.Throttled(); ok {
		t.Error("a 503 without Retry-After counted as a limit")
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"3": 3 * time.Second, " 0 ": 0, "Thu, 01 Jan 2026 00:00:10 GMT": 10 * time.Second, "Wed, 31 Dec 2025 23:00:00 GMT": 0,
	} {
		if d, ok := retryAfter(v, now); !ok || d != want {
			t.Errorf("retryAfter(%q) = %v %v", v, d, ok)
		}
	}
	for _, v := range []string{"", "soon", "-4"} {
		if _, ok := retryAfter(v, now); ok {
			t.Errorf("retryAfter(%q) parsed", v)
		}
	}
}

// TestThrottleCutsOncePerBurst: requests in flight when the target first
// refused one, refused too, drop the rate once; a request sent after the
// drop, refused, drops it again.
func TestThrottleCutsOncePerBurst(t *testing.T) {
	t.Parallel()
	var th throttle
	sent := time.Now()
	for range 10 {
		_ = th.wait(context.Background()) // fills the window: the observed rate
	}
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"0"}}}
	th.mu.Lock()
	th.until = time.Time{}
	th.mu.Unlock()
	for range 10 {
		th.hit(resp, sent)
	}
	first := th.limiter.Limit()
	if th.cuts != 1 {
		t.Errorf("a burst of refusals cut the rate %d times", th.cuts)
	}
	time.Sleep(10 * time.Millisecond)
	th.hit(resp, time.Now())
	if second := th.limiter.Limit(); second != max(first/2, rate.Limit(minRate)) {
		t.Errorf("rate after a burst %v, after a later refusal %v", first, second)
	}
	if th.slowest != th.limiter.Limit() || th.refused.Load() != 11 {
		t.Errorf("slowest %v refused %d", th.slowest, th.refused.Load())
	}
}

// TestThrottleHoldsQueued: requests waiting their turn for the rate when a
// pause begins aren't released into it.
func TestThrottleHoldsQueued(t *testing.T) {
	t.Parallel()
	th := throttle{limiter: rate.NewLimiter(20, 1)}
	th.lastCut = time.Now()
	var wg sync.WaitGroup
	released := make(chan time.Time, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = th.wait(context.Background())
			released <- time.Now()
		}()
	}
	time.Sleep(60 * time.Millisecond) // some through, the rest queued
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"1"}}}
	th.hit(resp, time.Now())
	th.mu.Lock()
	until := th.until
	th.mu.Unlock()
	wg.Wait()
	close(released)
	n := 0
	for at := range released {
		if at.After(time.Now().Add(-time.Hour)) && at.Before(until) && at.After(until.Add(-time.Second+100*time.Millisecond)) {
			n++
		}
	}
	if n != 0 {
		t.Errorf("%d requests released during the pause", n)
	}
}

// TestThrottleOnePath: a form that refuses requests as too many on its own
// (WordPress's comment flood limit: 429 for every comment) makes only its
// own requests wait, then answer ErrThrottled at once; requests to the
// site's other pages are answered without waiting.
func TestThrottleOnePath(t *testing.T) {
	defer func(p time.Duration) { defaultPause = p }(defaultPause)
	defaultPause = 50 * time.Millisecond
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/comment" {
			posts.Add(1)
			http.Error(w, "You are posting comments too quickly.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// The site's other pages are fetched alongside, as a scan's are, and
	// answer: the limit is the form's own.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			if _, err := c.Get(ctx, srv.URL+"/page"); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	if _, err := c.Get(ctx, srv.URL+"/comment"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("first comment: %v", err)
	}
	<-done
	if _, err := c.Get(ctx, srv.URL+"/comment"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("second comment: %v", err)
	}
	sent := posts.Load()
	start := time.Now()
	if _, err := c.Get(ctx, srv.URL+"/comment"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("third comment: %v", err)
	}
	if posts.Load() != sent || time.Since(start) > 20*time.Millisecond {
		t.Errorf("a path given up on was sent again (%d, %d) or waited %s", sent, posts.Load(), time.Since(start))
	}
	start = time.Now()
	for range 5 {
		if ex, err := c.Get(ctx, srv.URL+"/page"); err != nil || ex.Response.StatusCode != http.StatusOK {
			t.Fatalf("page: %v", err)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the other pages waited %s", d)
	}
}

// TestThrottleFloodLimit: a form that takes one post per interval and
// refuses the rest (WordPress's comment flood limit), posted to in turn as
// a check does, is waited out a few times, then given up on: its requests
// answer ErrThrottled at once rather than each waiting out the interval.
func TestThrottleFloodLimit(t *testing.T) {
	defer func(p, r time.Duration) { defaultPause, slowRecovery = p, r }(defaultPause, slowRecovery)
	defaultPause, slowRecovery = 50*time.Millisecond, 300*time.Millisecond
	const interval = 400 * time.Millisecond
	var mu sync.Mutex
	var last time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) < interval {
			http.Error(w, "You are posting comments too quickly.", http.StatusTooManyRequests)
			return
		}
		last = time.Now()
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	var answered, throttled int
	for range 20 {
		start := time.Now()
		_, err := c.Get(context.Background(), srv.URL+"/wp-comments-post.php")
		switch {
		case err == nil:
			answered++
		case errors.Is(err, ErrThrottled):
			throttled++
			if throttled > 1 && time.Since(start) > 20*time.Millisecond {
				t.Errorf("a request to the path given up on waited %s", time.Since(start))
			}
		default:
			t.Fatal(err)
		}
	}
	if answered == 0 || answered > 6 || throttled < 14 {
		t.Errorf("answered %d, throttled %d", answered, throttled)
	}
}

// TestThrottleOneRoute: a route each record has its own path under
// (BookStack's /books/<slug>/export/<format>, limited per minute) refuses
// on several paths: they wait, and the site's other pages, answered all
// along, don't.
func TestThrottleOneRoute(t *testing.T) {
	// The package's settings, set before any request and put back after
	// every one has returned.
	defer func(p, w time.Duration) { defaultPause, maxRouteWait = p, w }(defaultPause, maxRouteWait)
	defaultPause, maxRouteWait = 200*time.Millisecond, 500*time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/export/") {
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, book := range []string{"handbook", "guide", "notes"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.Get(ctx, srv.URL+"/books/"+book+"/export/"+[]string{"pdf", "html", "plaintext"}[i])
		}()
		if _, err := c.Get(ctx, srv.URL+"/books/"+book); err != nil {
			t.Fatal(err)
		}
	}
	// The site's pages, while the exports wait: no pause of the site's.
	start := time.Now()
	for range 20 {
		if ex, err := c.Get(ctx, srv.URL+"/shelves"); err != nil || ex.Response.StatusCode != http.StatusOK {
			t.Fatalf("shelves: %v", err)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the site's other pages waited %s for one route's limit", took)
	}

	// Paused for long (Retry-After: 60, here 4, with a bound of half a
	// second), the route answers at once. The first refusal holds every
	// request, until other pages answer after it.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/export/") {
			w.Header().Set("Retry-After", "4")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv2.Close()
	c2, _ := New(Options{})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	// The site's pages first, as a crawl's; then each book's export, the
	// pages still answered between them.
	for _, book := range []string{"handbook", "guide", "notes"} {
		if _, err := c2.Get(ctx2, srv2.URL+"/books/"+book); err != nil {
			t.Fatal(err)
		}
	}
	for _, book := range []string{"handbook", "guide"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c2.Get(ctx2, srv2.URL+"/books/"+book+"/export/pdf")
		}()
		time.Sleep(100 * time.Millisecond)
		for range 2 {
			if _, err := c2.Get(ctx2, srv2.URL+"/shelves"); err != nil {
				t.Fatal(err)
			}
		}
	}
	time.Sleep(300 * time.Millisecond)
	start = time.Now()
	if _, err := c2.Get(ctx2, srv2.URL+"/books/notes/export/html"); !errors.Is(err, ErrThrottled) || time.Since(start) > time.Second {
		t.Errorf("a route paused for a minute: %v after %s", err, time.Since(start))
	}
	cancel()
	cancel2()
	wg.Wait()
}

// TestThrottleRouteSerial: a crawl that meets a book's exports one after
// another (each refused, Retry-After: 60), pages answering before and
// after them: no request waits out the minute.
func TestThrottleRouteSerial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/export/") {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, _ := New(Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	start := time.Now()
	for _, book := range []string{"handbook", "guide", "notes"} {
		if _, err := c.Get(ctx, srv.URL+"/books/"+book); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"html", "pdf", "plaintext", "markdown", "zip"} {
			_, _ = c.Get(ctx, srv.URL+"/books/"+book+"/export/"+f)
		}
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("a crawl over three books' exports took %s", took)
	}
	if ex, err := c.Get(ctx, srv.URL+"/shelves"); err != nil || ex.Response.StatusCode != http.StatusOK {
		t.Errorf("shelves after: %v", err)
	}
}

// TestThrottleProbeLocalizes: the first refusal, from one endpoint, before
// any other page answered (Nextcloud's settings/api/apps/media, with
// Retry-After: 120), would pause every path; the site's root answers a
// probe, so only that endpoint waits.
func TestThrottleProbeLocalizes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/settings/api/apps/media" {
			w.Header().Set("Retry-After", "120")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, _ := New(Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := c.Get(ctx, srv.URL+"/settings/api/apps/media"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("the limited endpoint: %v", err)
	}
	start := time.Now()
	for range 5 {
		if ex, err := c.Get(ctx, srv.URL+"/apps/files/"); err != nil || ex.Response.StatusCode != http.StatusOK {
			t.Fatalf("another page: %v", err)
		}
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("other pages waited %s for one endpoint's limit", took)
	}
}

// TestThrottleRouteBesideAnother: a route known to have a limit of its own
// (BookStack's exports) keeps it when another path refuses a request too
// (its API): later exports refused don't pause or slow the whole site. Two
// more paths refusing, sharing no route, is still the site's limit.
func TestThrottleRouteBesideAnother(t *testing.T) {
	t.Parallel()
	var refusing sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, once := refusing.LoadAndDelete(r.URL.Path)
		if once || strings.Contains(r.URL.Path, "/export/") {
			w.Header().Set("Retry-After", "4")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, _ := New(Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pages := func() {
		t.Helper()
		for range 10 {
			if ex, err := c.Get(ctx, srv.URL+"/shelves"); err != nil || ex.Response.StatusCode != http.StatusOK {
				t.Fatalf("shelves: %v", err)
			}
		}
	}
	start := time.Now()
	refusing.Store("/api/audit-log", true)
	for _, u := range []string{"/books/a/export/pdf", "/books/b/export/pdf", "/api/audit-log", "/books/c/export/pdf", "/books/d/export/html"} {
		pages()
		_, _ = c.Get(ctx, srv.URL+u)
	}
	pages()
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the site's other pages waited %s for one route's limit", took)
	}
	if rate, _ := c.ThrottleNow(); rate != 0 {
		t.Errorf("the whole site was slowed to %.1f requests a second", rate)
	}

	refusing.Store("/search", true)
	refusing.Store("/", true) // what a refusal is checked with
	_, _ = c.Get(ctx, srv.URL+"/search")
	if rate, _ := c.ThrottleNow(); rate == 0 {
		t.Error("two unrelated paths refused, and the site wasn't slowed")
	}
}

// TestThrottleRouteAnswersLast: some of a route's own pages answer just
// before others are refused (a page's five exports, at its limit): the
// rest of the site isn't paused.
func TestThrottleRouteAnswersLast(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/zip") || strings.HasSuffix(r.URL.Path, "/pdf") || r.URL.Path == "/" {
			w.Header().Set("Retry-After", "4")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c, _ := New(Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	for _, u := range []string{"/shelves", "/books/a/export/html", "/books/a/export/pdf", "/books/a/export/html", "/books/a/export/zip",
		"/books/b/export/html", "/books/b/export/pdf", "/shelves"} {
		_, _ = c.Get(ctx, srv.URL+u)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the site's other pages waited %s for one route's limit", took)
	}
	if rate, _ := c.ThrottleNow(); rate != 0 {
		t.Errorf("the whole site was slowed to %.1f requests a second", rate)
	}
}
