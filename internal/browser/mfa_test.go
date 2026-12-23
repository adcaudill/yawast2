package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const mfaSettings = `<title>Security</title><h1>Security</h1>
<section><h2>Password</h2><form method="post" action="/password"><label>Current password <input type="password" name="current"></label><button>Change</button></form></section>
<section><p>Two-factor authentication is on.</p><form method="post" action="/off"><label>Password <input type="password" name="password"></label><button>Disable two-factor authentication</button></form></section>
<section><h2>Recovery codes</h2><form method="post" action="/renew"><button>Generate new recovery codes</button></form></section>`

// mfaSite is a settings page with a second factor on: turned off with the
// password alone, and refused with a page that has no form.
func mfaSite(t *testing.T) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	var off atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/off":
			if r.PostFormValue("password") != "right" {
				fmt.Fprint(w, "<p>Wrong password.</p>")
				return
			}
			off.Store(true)
			fmt.Fprint(w, "<p>Two-factor authentication is off.</p>")
		case "/renew":
			fmt.Fprint(w, "<h1>Recovery codes</h1><p>Keep these recovery codes somewhere safe. The old ones no longer work.</p><ul>")
			for i := range 8 {
				fmt.Fprintf(w, "<li>ab%dcd-%dfe9%d</li>", i, i, i)
			}
			fmt.Fprint(w, "</ul>")
		case "/prompt":
			fmt.Fprint(w, `<form method="post" action="/code"><input name="code" autocomplete="one-time-code"><label><input type="checkbox" name="terms"> I agree</label>`+
				`<label><input type="checkbox" name="remember"> Remember this device</label><button>Verify</button></form>`+
				`<form method="post" action="/resend"><button>Send another code</button></form>`)
		case "/resend":
			fmt.Fprint(w, "<title>resent</title>")
		default:
			fmt.Fprint(w, mfaSettings)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &off
}

func TestSecondFactorSettings(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := NewPool(Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	srv, off := mfaSite(t)
	ctx := context.Background()
	open := func(p string) *Tab {
		tab, err := pool.NewIsolatedTab(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tab.Close)
		if err := tab.Navigate(ctx, srv.URL+p); err != nil {
			t.Fatal(err)
		}
		return tab
	}

	for _, pw := range []string{"wrong", "right"} {
		tab := open("/")
		if asked, pressed := tab.DisableTOTP(ctx); !asked || !pressed {
			t.Errorf("DisableTOTP: asked %v, pressed %v", asked, pressed)
		}
		if !tab.AnswerReauth(ctx, pw, "") || off.Load() != (pw == "right") {
			t.Errorf("answered with the %s password: off %v", pw, off.Load())
		}
	}

	if codes := open("/").RenewRecovery(ctx, "right", nil); len(codes) != 8 || !slices.Contains(codes, "ab3cd-3fe93") {
		t.Errorf("RenewRecovery: %q", codes)
	}

	tab := open("/prompt")
	if !tab.TrustDevice() {
		t.Error("TrustDevice: no checkbox found")
	}
	if got, _ := Evaluate[string](tab, `Array.from(document.querySelectorAll('input:checked')).map(e => e.name).join()`); got != "remember" {
		t.Errorf("ticked %q", got)
	}
	if !tab.ResendCode(ctx) {
		t.Error("ResendCode: no control found")
	}
	if got, _ := Evaluate[string](tab, `document.title`); !strings.Contains(got, "resent") {
		t.Errorf("after ResendCode: %q", got)
	}
}
