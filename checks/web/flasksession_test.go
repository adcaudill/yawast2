package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// Cookies Flask 3.1 signed: with "secret", and with a random key.
const (
	flaskSecret = "eyJjYXJ0IjpbXSwidXNlcl9pZCI6MX0.ayPVDA.jmt7m3VE5Q_CzgK-aZMKxpH4-xQ" //nolint:gosec // a test cookie
	flaskRandom = "eyJjYXJ0IjpbXX0.ayPVLQ.Pi6h1tWWBZoqwfUmW4VAYxYSMnA"
)

func flaskSite(cookie string, superset bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case superset && r.URL.Path == "/":
			http.Redirect(w, r, "/superset/welcome/", http.StatusFound)
		case superset && r.URL.Path == "/login/":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: cookie, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			fmt.Fprint(w, `<html><title>Superset</title></html>`)
		case !superset && r.URL.Path == "/":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: cookie, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			fmt.Fprint(w, `<html><title>Shop</title></html>`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestFlaskSession(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cookie   string
		superset bool
		want     string
	}{
		{flaskSecret, false, ruleFlaskSecret},
		{flaskRandom, false, ""},
		{flaskSecret, true, ruleSupersetSecret}, // a known key on Superset is Superset's flaw
		{flaskRandom, true, ""},
	} {
		srv := httptest.NewServer(flaskSite(tt.cookie, tt.superset))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, FlaskSession{})
		srv.Close()
		got := ""
		for _, f := range rep.Findings {
			got = f.RuleID
		}
		if got != tt.want {
			t.Errorf("superset %v, cookie %s: %q, want %q", tt.superset, tt.cookie[:12], got, tt.want)
		}
	}
}
