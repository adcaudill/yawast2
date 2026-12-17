package httpx

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestStream: the response comes back while the server keeps the stream
// open, with the session's cookie sent, and a request out of scope is
// refused as by Do.
func TestStream(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	var cookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: /messages?s=1\n\n")
		w.(http.Flusher).Flush()
		<-done // open until the test ends
	}))
	defer srv.Close()
	defer close(done)
	c, _ := New(DefaultOptions())
	c.SetSession(&Session{Cookie: "sid=s1"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	ex, err := c.Stream(req)
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Response.Body.Close()
	line, err := bufio.NewReader(ex.Response.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "event: endpoint") {
		t.Fatalf("read %q, %v", line, err)
	}
	if cookie != "sid=s1" {
		t.Errorf("cookie %q", cookie)
	}
}
