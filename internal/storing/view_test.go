package storing

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestViewerSignsInAgain: another account's session that ended is made
// again, and the page fetched in the new one; a page the account may not
// open, which also asks for a sign-in, isn't taken for an ended session.
func TestViewerSignsInAgain(t *testing.T) {
	t.Parallel()
	good := "sid=1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != good || r.URL.Path == "/forbidden" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, "queue")
	}))
	defer srv.Close()
	client, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(srv.URL + "/")
	env := &engine.Env{Target: target, HTTP: client, KB: engine.NewKB(), Log: slog.New(slog.DiscardHandler)}
	v := NewViewer("agent", "admin", &httpx.Session{Cookie: "sid=1"})
	v.Landing = srv.URL + "/home"
	v.SignedOut = func(ex *httpx.Exchange) bool { return ex.Response.StatusCode == http.StatusFound }
	signIns := 0
	v.SignIn = func(context.Context) (*httpx.Session, error) {
		signIns++
		return &httpx.Session{Cookie: good}, nil
	}
	status := func(p string) int {
		t.Helper()
		ex, err := v.Get(t.Context(), env, srv.URL+p)
		if err != nil {
			t.Fatal(err)
		}
		return ex.Response.StatusCode
	}
	if got := status("/forbidden"); got != http.StatusFound || signIns != 0 {
		t.Errorf("a page it may not open: %d, signed in again %d times", got, signIns)
	}
	good = "sid=2" // the session ends
	v.checked = v.checked.Add(-checkViewerEvery)
	if got := status("/queue"); got != http.StatusOK || signIns != 1 {
		t.Errorf("after the session ended: %d, signed in again %d times", got, signIns)
	}
}
