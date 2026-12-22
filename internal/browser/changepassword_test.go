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

// Nextcloud's security settings: the password section is no form (Vue
// inputs and a button), beside a list of devices to revoke or remove.
const nextcloudSecurity = `<div id="content"><div class="settings-section"><h2>Password</h2>
<div><input id="old-pass" type="password" autocomplete="current-password" placeholder="Current password">
<input id="new-pass" type="password" autocomplete="new-password" placeholder="New password">
<button type="button">Change password</button></div></div>
<div class="settings-section"><h2>Devices &amp; sessions</h2><p>Web, desktop and mobile clients currently logged in to your account.</p>
<ul><li>Firefox <button>Revoke</button> <button>Wipe device</button></li></ul><p>You can remove a device here.</p></div></div>`

// A first-run wizard over the page that keeps the focus (Nextcloud's, on
// a new account's first pages): keys typed go to it until it's closed.
const wizard = `<div id="wiz" role="dialog" aria-modal="true" tabindex="-1" style="position:fixed;inset:0;background:#fff"><h2>Welcome!</h2>
<button id="wizclose" aria-label="Close">×</button></div>
<script>const wiz = document.getElementById('wiz'); wiz.focus();
document.addEventListener('focusin', e => { if (wiz.style.display !== 'none' && !wiz.contains(e.target)) wiz.focus(); });
document.getElementById('wizclose').onclick = () => { wiz.style.display = 'none'; };</script>`

// Joomla's profile: the new password's inputs marked so, in a form whose
// other sections offer to remove things (a factor, a key).
const joomlaProfile = `<form id="member-profile" action="/profile" method="post"><fieldset><legend>Edit Your Profile</legend>
<label for="jform_password1">Password</label><input type="password" name="jform[password1]" id="jform_password1" autocomplete="new-password">
<label for="jform_password2">Confirm Password</label><input type="password" name="jform[password2]" id="jform_password2" autocomplete="new-password"></fieldset>
<fieldset><legend>Multi-factor Authentication</legend><p>Remove a method you no longer use.</p></fieldset><button>Submit</button></form>`

// WordPress's profile: "Set New Password" (a disclosure) shows one input,
// the generated password in the clear; "Update Profile" saves the form.
const wordpressProfile = `<form id="your-profile" action="/profile" method="post"><input type="hidden" name="_wpnonce" value="n">
<button type="button" id="gen" class="wp-generate-pw" aria-expanded="false">Set New Password</button>
<div id="wrap" style="display:none"><input type="text" name="pass1" id="pass1" autocomplete="new-password" value="g3nerated!"></div>
<input type="submit" name="submit" value="Update Profile"></form>
<script>document.getElementById('gen').onclick = function () { document.getElementById('wrap').style.display = 'block'; this.setAttribute('aria-expanded', 'true'); };</script>`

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
	mux.HandleFunc("GET /security", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+nextcloudSecurity+"</body></html>")
	})
	mux.HandleFunc("GET /wizard", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+giteaAccount+wizard+"</body></html>")
	})
	mux.HandleFunc("GET /wordpress", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+wordpressProfile+"</body></html>")
	})
	mux.HandleFunc("GET /joomla", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+joomlaProfile+"</body></html>")
	})
	mux.HandleFunc("GET /delete-page", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+deleteOnly+"</body></html>")
	})
	mux.HandleFunc("POST /{what}", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		posted[r.PathValue("what")] = r.PostForm.Get("old_password") + "|" + r.PostForm.Get("password") + "|" + r.PostForm.Get("retype")
		if r.PathValue("what") == "profile" {
			posted["profile"] = "|" + r.PostForm.Get("pass1") + "|"
		}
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
	if err := tab.Navigate(ctx, srv.URL+"/wordpress"); err != nil {
		t.Fatal(err)
	}
	if !tab.ClickLabeled(ctx, "Set New Password@password") {
		t.Fatal("Set New Password not pressed")
	}
	if f := tab.FindPasswordChange(); !f.Found {
		t.Fatalf("a new password shown in the clear: %+v", f)
	}
	if !tab.ChangePassword(ctx, "", "New-pass-67890") {
		t.Fatal("WordPress's form not submitted")
	}
	mu.Lock()
	if posted["profile"] != "|New-pass-67890|" {
		t.Errorf("WordPress's form posted %q", posted["profile"])
	}
	mu.Unlock()
	if err := tab.Navigate(ctx, srv.URL+"/joomla"); err != nil {
		t.Fatal(err)
	}
	if f := tab.FindPasswordChange(); !f.Found {
		t.Errorf("a profile whose other sections say remove: %+v", f)
	}
	if err := tab.Navigate(ctx, srv.URL+"/security"); err != nil {
		t.Fatal(err)
	}
	if f := tab.FindPasswordChange(); !f.Found || !f.Current {
		t.Errorf("a password section in no form, beside a device list: %+v", f)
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
	if posted["change"] != "Old-pass-12345|New-pass-67890|New-pass-67890" || posted["delete"] != "" {
		t.Errorf("posted %v", posted)
	}
	delete(posted, "change")
	mu.Unlock()

	// The wizard is closed, and the keys reach the form.
	if err := tab.Navigate(ctx, srv.URL+"/wizard"); err != nil {
		t.Fatal(err)
	}
	if !tab.ChangePassword(ctx, "Old-pass-12345", "New-pass-67890") {
		t.Fatal("not submitted under a wizard")
	}
	mu.Lock()
	defer mu.Unlock()
	if posted["change"] != "Old-pass-12345|New-pass-67890|New-pass-67890" {
		t.Errorf("under a wizard, posted %v", posted)
	}
}
