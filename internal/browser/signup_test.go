package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// A form filled again on a page that keeps its inputs' values itself, and
// draws them again (as React's do), sends what was typed last, not both.
func TestFillAgainControlledInputs(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := NewPool(Config{})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	const script = `<script>const state = {};
		for (const e of document.querySelectorAll('input')) { state[e.name] = '';
			e.addEventListener('input', () => { state[e.name] = e.value; });
			// Set by a script, the value is soon drawn as it was.
			const own = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
			Object.defineProperty(e, 'value', {get: () => own.get.call(e), set: v => { own.set.call(e, v); queueMicrotask(() => own.set.call(e, state[e.name])); }}); }
		document.forms[0].onsubmit = e => { e.preventDefault(); fetch('/send', {method: 'POST', body: new URLSearchParams(state)}); }</script>`
	var sent []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Create your account</h1><form><input name="email" type="email"><input name="password" type="password"><button>Sign up</button></form>`+script)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Sign in</h1><form><input name="email" autocomplete="username"><input name="password" type="password"><button>Sign in</button></form>`+script)
	})
	mux.HandleFunc("POST /send", func(_ http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.FormValue("email")+" "+r.FormValue("password"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tab.Close()
	want := []string{"a@b.example First-pass-1", "a@b.example Second-pass-2"}
	for _, page := range []string{"/signup", "/login"} {
		sent = nil
		if err := tab.Navigate(ctx, srv.URL+page); err != nil {
			t.Fatal(err)
		}
		for _, pass := range []string{"First-pass-1", "Second-pass-2"} {
			if page == "/login" {
				_, err = tab.SubmitLogin(ctx, "a@b.example", pass)
			} else {
				_, err = tab.SubmitSignup(ctx, func(f SignupField) string {
					if f.Role == "password" {
						return pass
					}
					return "a@b.example"
				})
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(sent, want) {
			t.Errorf("%s: %q", page, sent)
		}
	}
}
