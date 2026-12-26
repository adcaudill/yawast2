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

// TestKeysLost: a page that loses some of the keys typed into its password
// field once hasn't a limit on the length; one whose field has a maxlength
// does.
func TestKeysLost(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for name, c := range map[string]struct {
		attr, script string
		limited      bool
	}{
		"keys lost once": {script: `<script>let lost = 0; document.querySelector('[name=password_new]').addEventListener('input', e => {
			if (e.target.value.length > 30 && lost < 11) { lost++; e.target.value = e.target.value.slice(0, -1); } });</script>`},
		"maxlength": {attr: `maxlength="53"`, limited: true},
	} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `<html><a href="/account/password">Change password</a></html>`)
			})
			mux.HandleFunc("/account/password", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `<html><h1>Change your password</h1><form action="#" method="GET">
New password: <input type="password" name="password_new" %s> Confirm new password: <input type="password" name="password_conf">
<input type="submit" value="Change" name="Change"></form>%s</html>`, c.attr, c.script)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10}, passwordpolicy.Check{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
			}
			if limited := strings.Contains(strings.Join(got, " "), "max-length"); limited != c.limited {
				t.Errorf("a limit on the length: %v, want %v (findings %v)", limited, c.limited, got)
			}
		})
	}
}
