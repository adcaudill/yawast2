package passwordpolicy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/passwordpolicy"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGetPasswordChangeHeld: a password change sent by GET (DVWA's:
// password_new and password_conf in the URL) is tried in the page only;
// the browser holds its navigation, so the password never changes.
func TestGetPasswordChangeHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	var changed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/account/password">Change password</a></html>`)
	})
	mux.HandleFunc("/account/password", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("password_new") != "" {
			changed.Add(1)
			fmt.Fprint(w, `<html><pre>Password Changed.</pre></html>`)
			return
		}
		fmt.Fprint(w, `<html><h1>Change your password</h1><form action="#" method="GET">
New password:<br /><input type="password" AUTOCOMPLETE="off" name="password_new"><br />
Confirm new password:<br /><input type="password" AUTOCOMPLETE="off" name="password_conf"><br />
<input type="submit" value="Change" name="Change"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10}, passwordpolicy.Check{})
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "no Chrome") {
				t.Skip(n)
			}
		}
	}
	if n := changed.Load(); n > 0 {
		t.Errorf("the password was changed %d times", n)
	}
}
