package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// wpPage is a WordPress home page (its theme's stylesheet under wp-content).
const wpPage = `<html><head><link rel="stylesheet" href="/wp-content/themes/t/style.css"></head></html>`

// TestWordPressWCPay: a site answering users/me as user 1 for the header
// (WooCommerce Payments 5.6.1) is reported; one refusing it isn't.
func TestWordPressWCPay(t *testing.T) {
	for _, vuln := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/wp-json/wp/v2/users/me" {
				w.Header().Set("Content-Type", "application/json")
				if vuln && r.Header.Get(wcpayHeader) == "1" {
					fmt.Fprint(w, `{"id":1,"name":"admin","slug":"admin"}`)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"code":"rest_not_logged_in"}`)
				return
			}
			fmt.Fprint(w, wpPage)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressWCPay{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleWPWCPay)) == 1; got != vuln {
			t.Errorf("vulnerable %v: found %v", vuln, got)
		}
	}
}

// TestWordPressRSSSL: a two-factor step that sets a sign-in cookie for a
// made-up nonce (Really Simple Security 9.1.1) is reported; one refusing
// it (9.1.2), and a site whose index lacks the step, aren't.
func TestWordPressRSSSL(t *testing.T) {
	for _, tt := range []struct {
		listed, vuln, want bool
	}{{true, true, true}, {true, false, false}, {false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/wp-json/":
				w.Header().Set("Content-Type", "application/json")
				if tt.listed {
					fmt.Fprint(w, `{"routes":{"/reallysimplessl/v1/two_fa/skip_onboarding":{}}}`)
					return
				}
				fmt.Fprint(w, `{"routes":{}}`)
			case "/wp-json/" + rssslSkip:
				b, _ := io.ReadAll(r.Body)
				if tt.vuln && strings.Contains(string(b), `"login_nonce"`) {
					http.SetCookie(w, &http.Cookie{Name: "wordpress_logged_in_x", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
					fmt.Fprint(w, `{"redirect_to":"\/"}`)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"Invalid login nonce"}`)
			default:
				fmt.Fprint(w, wpPage)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressRSSSL{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleWPRSSSL)) == 1; got != tt.want {
			t.Errorf("%+v: found %v", tt, got)
		}
	}
}
