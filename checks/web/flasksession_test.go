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
	// Airflow 1.10.10's /admin/ session, signed with temporary_key.
	airflowDefault = "eyJjc3JmX3Rva2VuIjoiYTZmY2FlNmI1NjQ4ZjhlNzQxMmUxMGViZDI4YWUzM2NhY2IxMDY4MyJ9.ayScXg.c7r9gMBGDjLNWkqyC7c5mi-UAfk"
)

// adminSite redirects / to /admin/, which sets the session; airflow says
// it's Airflow's UI.
func adminSite(cookie string, airflow bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/admin/", http.StatusFound)
		case "/admin/":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: cookie, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			if airflow {
				fmt.Fprint(w, `<html><title>Airflow - DAGs</title></html>`)
				return
			}
			fmt.Fprint(w, `<html><title>Admin</title></html>`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestFlaskSessionAirflow(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cookie  string
		airflow bool
		want    string
	}{
		{airflowDefault, true, ruleAirflowSecret},
		{airflowDefault, false, ruleAirflowSecret}, // Airflow's own key names its flaw
		{flaskSecret, false, ruleFlaskSecret},      // not Airflow: checked all the same
		{flaskRandom, true, ""},
	} {
		srv := httptest.NewServer(adminSite(tt.cookie, tt.airflow))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, FlaskSession{})
		srv.Close()
		got := ""
		for _, f := range rep.Findings {
			got = f.RuleID
		}
		if got != tt.want {
			t.Errorf("airflow %v, cookie %s: %q, want %q", tt.airflow, tt.cookie[:12], got, tt.want)
		}
	}
}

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
