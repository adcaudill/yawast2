package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestOptionCredentialsRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo the credentials back, as a debug page might.
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("auth=" + r.Header.Get("Authorization") + " key=" + r.Header.Get("X-Api-Key") + " cookie=" + r.Header.Get("Cookie"))) //nolint:gosec // a plain-text echo in a test
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.Headers = http.Header{"Authorization": {"Bearer tok3n-abcdef"}, "X-Api-Key": {"k3y-123456"}, "Accept": {"application/json"}}
	opts.Cookie = "session=c00kie-value; theme=dark"
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL + "/")
	for name, get := range map[string]func() (*Exchange, error){
		"client": func() (*Exchange, error) { return c.Get(context.Background(), srv.URL+"/") },
		"raw":    func() (*Exchange, error) { return c.Raw(context.Background(), u, "GET", "/") },
	} {
		ex, err := get()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(ex.Evidence())
		for _, secret := range []string{"tok3n-abcdef", "k3y-123456", "c00kie-value"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s: evidence holds %q: %s", name, secret, b)
			}
		}
		if !strings.Contains(string(b), "application/json") || !strings.Contains(string(b), "dark") {
			t.Errorf("%s: harmless values were redacted: %s", name, b)
		}
	}
}
