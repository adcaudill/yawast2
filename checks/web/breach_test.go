package web_test

import (
	"compress/gzip"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestBreach: a compressed page with an anti-forgery token that echoes a
// query parameter is reported; the same page uncompressed, and a compressed
// one with no secret, aren't (test/labs/breach has the same three).
func TestBreach(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name           string
		compress, csrf bool
		want           bool
	}{
		{"compressed, token, echo", true, true, true},
		{"not compressed", false, true, false},
		{"no secret", true, false, false},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := ""
			if tt.csrf {
				token = `<input type="hidden" name="csrf_token" value="9f2c4e7a1b8d3f6e0a5c2b9d8e7f6a1b">` //nolint:gosec // a test page's token
			}
			body := fmt.Sprintf(`<html><body><form method="post">%s<input name="email"></form><p>Results for: %s</p>%s</body></html>`,
				token, html.EscapeString(r.URL.Query().Get("q")), strings.Repeat("<p>filler</p>", 50))
			w.Header().Set("Content-Type", "text/html")
			if tt.compress && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				_, _ = zw.Write([]byte(body))
				_ = zw.Close()
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		rep := enginetest.Run(t, srv.URL+"/?q=shoes", engine.Safe, recon.Root{}, web.Breach{})
		srv.Close()
		fs := enginetest.Find(rep, "http.breach")
		if got := len(fs) == 1; got != tt.want {
			t.Errorf("%s: reported %v (%+v)", tt.name, got, fs)
		}
		if tt.want && len(fs) == 1 && fs[0].Location.Parameter != "q" {
			t.Errorf("%s: parameter %q", tt.name, fs[0].Location.Parameter)
		}
	}
}
