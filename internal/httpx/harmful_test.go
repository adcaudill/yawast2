package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestHarmful: a request Options.Harmful names is never sent, and counted.
func TestHarmful(t *testing.T) {
	t.Parallel()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = append(got, r.URL.RequestURI()) }))
	defer srv.Close()
	c, err := New(Options{Harmful: func(_ string, u *url.URL) bool { return u.Query().Get("action") == "deactivate" }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), srv.URL+"/plugins.php?action=deactivate"); !errors.Is(err, ErrHarmful) {
		t.Errorf("err %v", err)
	}
	if _, err := c.Get(context.Background(), srv.URL+"/plugins.php"); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[/plugins.php]" || c.HarmfulCount() != 1 {
		t.Errorf("sent %v, held %d", got, c.HarmfulCount())
	}
}
