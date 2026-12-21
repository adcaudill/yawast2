package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Flarum's settings: the address isn't on the page, but in a dialog a
// "Change Email" button opens, with the current password.
const flarumSettings = `<html><body><h2>Account</h2>
<button id="cp">Change Password</button> <button id="ce">Change Email</button>
<div id="modal"></div>
<script>
document.getElementById('ce').onclick = () => {
  document.getElementById('modal').innerHTML = '<div role="dialog"><form method="post" action="/email">' +
    '<input type="email" name="email" value="old@lab.test"><input type="password" name="password" placeholder="Confirm Password">' +
    '<button type="submit">Save Changes</button></form></div>';
};
</script></body></html>`

func TestOpenEmailChange(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	var mu sync.Mutex
	posted := ""
	mux := http.NewServeMux()
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, flarumSettings) })
	mux.HandleFunc("POST /email", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		posted = r.PostForm.Get("email") + "|" + r.PostForm.Get("password")
		mu.Unlock()
		fmt.Fprint(w, "<p>Check your new address.</p>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	pool := NewPool(Config{})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	ctx := context.Background()
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tab.Close()
	if err := tab.Navigate(ctx, srv.URL+"/settings"); err != nil {
		t.Fatal(err)
	}
	if tab.FindEmailField("old@lab.test") {
		t.Fatal("a field found before the dialog opened")
	}
	if !tab.OpenEmailChange(ctx) || !tab.FindEmailField("old@lab.test") {
		t.Fatal("the dialog's field not found")
	}
	if !tab.ChangeEmail(ctx, "old@lab.test", "new@lab.test", "Pass-12345") {
		t.Fatal("not submitted")
	}
	mu.Lock()
	defer mu.Unlock()
	if posted != "new@lab.test|Pass-12345" {
		t.Errorf("posted %q", posted)
	}
}
