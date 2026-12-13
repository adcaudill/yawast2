package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestUsedUpByViewing(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		`<p>This secret link and all content will be <b>deleted</b> in</p> <p>49 more views</p>`:                                                  true,
		`<p>This secret link and all content will be deleted in <span>30 days</span> or <span>49 more views</span> (whichever occurs first).</p>`: true,
		`<span>3 views remaining</span>`:                           true,
		`<div>This message will be deleted after viewing.</div>`:   true,
		`<th>Views</th><th>Expires</th><td>5 views</td>`:           false,
		`<p>Pushes expire after 7 days or 5 views by default.</p>`: false,
		`<p>This page was viewed 120 times.</p>`:                   false,
	} {
		ex := &Exchange{Response: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}}, Body: []byte(body)}
		if got := usedUpByViewing(ex); got != want {
			t.Errorf("usedUpByViewing(%q) = %v", body, got)
		}
	}
}

// TestConsumedHeld: a page that counts down its views is viewed once; its
// later GETs, with any query, are held; other pages aren't.
func TestConsumedHeld(t *testing.T) {
	t.Parallel()
	var views atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/p/abc" {
			n := views.Add(1)
			fmt.Fprintf(w, "<p>This secret link will be deleted in %d more views</p>", 50-n)
			return
		}
		fmt.Fprint(w, "<p>hello</p>")
	}))
	defer srv.Close()
	c, _ := New(Options{SpareViewLimited: true})
	ctx := context.Background()
	if _, err := c.Get(ctx, srv.URL+"/p/abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, srv.URL+"/p/abc?locale=de"); !errors.Is(err, ErrConsumedByViewing) {
		t.Errorf("second view: %v", err)
	}
	if _, err := c.Get(ctx, srv.URL+"/other"); err != nil {
		t.Errorf("other page: %v", err)
	}
	if views.Load() != 1 || len(c.ConsumedPages()) != 1 || c.HarmfulCount() != 1 {
		t.Errorf("views %d, pages %v, held %d", views.Load(), c.ConsumedPages(), c.HarmfulCount())
	}
	off, _ := New(Options{})
	_, _ = off.Get(ctx, srv.URL+"/p/abc")
	if _, err := off.Get(ctx, srv.URL+"/p/abc"); err != nil {
		t.Errorf("--destructive: %v", err)
	}
}
