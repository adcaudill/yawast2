package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Gitea's account page: an autofill decoy in the change form, and a
// delete form with a password and a "Confirm Deletion" button.
const giteaAccount = `<form action="/change" method="post">
<div class="autofill-dummy" aria-hidden="true"><input type="text" name="_autofill_dummy_username" tabindex="-1"><input type="password" name="_autofill_dummy_password" tabindex="-1"></div>
<label for="old">Current Password</label><input id="old" name="old_password" type="password" autocomplete="current-password" required>
<label for="pw">New Password</label><input id="pw" name="password" type="password" autocomplete="new-password" required>
<label for="re">Confirm New Password</label><input id="re" name="retype" type="password" autocomplete="new-password" required>
<button>Update Password</button></form>`

const deleteOnly = `<form action="/delete" method="post"><p>Deleting your account removes everything.</p>
<div aria-hidden="true"><input type="password" name="_autofill_dummy_password" tabindex="-1"></div>
<label for="pc">Password</label><input id="pc" name="password" type="password" required>
<label for="pc2">Confirm password</label><input id="pc2" name="password2" type="password" required>
<button>Confirm Deletion</button></form>`

func TestChangePassword(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	var mu sync.Mutex
	posted := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+giteaAccount+deleteOnly+"</body></html>")
	})
	mux.HandleFunc("GET /delete-page", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+deleteOnly+"</body></html>")
	})
	mux.HandleFunc("POST /{what}", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		posted[r.PathValue("what")] = r.PostForm.Get("old_password") + "|" + r.PostForm.Get("password") + "|" + r.PostForm.Get("retype")
		mu.Unlock()
		fmt.Fprint(w, "<p>Done.</p>")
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
	if err := tab.Navigate(ctx, srv.URL+"/delete-page"); err != nil {
		t.Fatal(err)
	}
	if f := tab.FindPasswordChange(); f.Found {
		t.Errorf("a delete form taken for a password change: %+v", f)
	}
	if err := tab.Navigate(ctx, srv.URL+"/account"); err != nil {
		t.Fatal(err)
	}
	if f := tab.FindPasswordChange(); !f.Found || !f.Current {
		t.Fatalf("change form: %+v", f)
	}
	if !tab.ChangePassword(ctx, "Old-pass-12345", "New-pass-67890") {
		t.Fatal("not submitted")
	}
	mu.Lock()
	defer mu.Unlock()
	if posted["change"] != "Old-pass-12345|New-pass-67890|New-pass-67890" || posted["delete"] != "" {
		t.Errorf("posted %v", posted)
	}
}
