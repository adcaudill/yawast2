package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A sign-in the site takes seconds to answer isn't judged before its
// answer, whether its page's script sends it or its form.
func TestSubmitLoginSlowAnswer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := NewPool(Config{})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	const form = `<html><body><h1>Sign in</h1><form method="post" action="/login"><input name="user" autocomplete="username">` +
		`<input type="password" name="pass"><button>Sign in</button></form>%s</body></html>`
	const script = `<script>document.forms[0].onsubmit = async e => { e.preventDefault();
		const r = await fetch('/login', {method: 'POST', body: new URLSearchParams(new FormData(e.target))}); if (r.ok) location.href = '/home'; }</script>`
	for _, tt := range []struct{ name, script, pass string }{
		{"a script's", script, "right"},
		{"a form's", "", "right"},
		{"refused", script, "wrong"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, form, tt.script) })
			mux.HandleFunc("GET /home", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<h1>Hello</h1>") })
			mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(3500 * time.Millisecond)
				switch {
				case r.FormValue("pass") != "right":
					http.Error(w, "wrong", http.StatusUnauthorized)
				case tt.script == "":
					http.Redirect(w, r, "/home", http.StatusSeeOther)
				}
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			ctx := context.Background()
			tab, err := pool.NewIsolatedTab(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tab.Close()
			if err := tab.Navigate(ctx, srv.URL+"/login"); err != nil {
				t.Fatal(err)
			}
			a, err := tab.SubmitLogin(ctx, "scan", tt.pass)
			if err != nil {
				t.Fatal(err)
			}
			if a.SignedIn() != (tt.pass == "right") {
				t.Errorf("signed in: %v, at %s", a.SignedIn(), a.Location)
			}
			if tt.pass == "wrong" && (len(a.Requests) == 0 || a.Requests[len(a.Requests)-1].Status != http.StatusUnauthorized) {
				t.Errorf("the refusal wasn't seen: %+v", a.Requests)
			}
		})
	}
}

// TestSubmitLoginDialog: a dialog that opens over the sign-in form as it's
// filled takes the focus, and the keys (OpenEMR's product registration): it's closed, and the
// account typed again.
func TestSubmitLoginDialog(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := NewPool(Config{})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	const page = `<html><body><h1>Sign in</h1><form method="post" action="/login"><input name="user" autocomplete="username">
<input type="password" name="pass"><button>Sign in</button></form>
<div role="dialog" id="d">Register your copy
<input type="email" id="mail"><button type="button" onclick="document.getElementById('d').remove()">No thanks</button></div>
<script>const d = document.getElementById('d'); d.hidden = true;
let shown = false;
document.addEventListener('input', e => { if (!shown && e.target.value) { shown = true; d.hidden = false; document.getElementById('mail').focus(); } });</script></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, page) })
	mux.HandleFunc("GET /home", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<h1>Hello</h1>") })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("user") != "scan" || r.FormValue("pass") != "right" {
			http.Error(w, "wrong", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tab.Close()
	if err := tab.Navigate(ctx, srv.URL+"/login"); err != nil {
		t.Fatal(err)
	}
	a, err := tab.SubmitLogin(ctx, "scan", "right")
	if err != nil {
		t.Fatal(err)
	}
	if a.Location != srv.URL+"/home" {
		t.Errorf("not signed in, at %s: %+v", a.Location, a.Requests)
	}
}
