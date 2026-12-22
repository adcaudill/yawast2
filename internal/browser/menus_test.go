package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// mattermostLike: the account's settings are a dialog, from the avatar's
// menu ("Profile"), its Security tab, and "Edit" beside the password.
const mattermostLike = `<html><body>
<button id="avatar" aria-haspopup="menu" aria-label="Current status: Online. Select to open profile and status menu."><img alt="avatar" src="data:,"></button>
<ul id="menu" role="menu" style="display:none"><li><button role="menuitem" id="profile">Profile</button></li><li><button role="menuitem">Log Out</button></li></ul>
<div id="dialog" role="dialog" style="display:none"><button role="tab" id="general">General</button><button role="tab" id="security">Security</button>
<div id="sec" style="display:none"><div class="setting"><span>Password</span> <button id="edit">Edit</button></div>
<form id="pw" style="display:none"><input type="password" autocomplete="current-password" aria-label="Current password">
<input type="password" autocomplete="new-password" aria-label="New password"><input type="password" autocomplete="new-password" aria-label="Retype new password">
<button>Save</button></form></div></div>
<script>
const show = id => document.getElementById(id).style.display = 'block';
document.getElementById('avatar').onclick = () => show('menu');
document.getElementById('profile').onclick = () => { document.getElementById('menu').style.display = 'none'; show('dialog'); };
document.getElementById('security').onclick = () => show('sec');
document.getElementById('edit').onclick = () => show('pw');
</script></body></html>`

func TestMenusRevealPasswordForm(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, mattermostLike) }))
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
	if err := tab.Navigate(ctx, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if tab.FindPasswordChange().Found {
		t.Fatal("found before any menu opened")
	}
	if n := tab.MenuTriggers(); n < 1 || !tab.OpenMenu(ctx, 0) {
		t.Fatalf("triggers: %d", n)
	}
	items := tab.MenuItems()
	if !slices.Contains(items, "Profile") || slices.Contains(items, "Log Out") {
		t.Fatalf("items: %v", items)
	}
	steps := MenuSteps{"0", "Profile"}
	if !tab.ClickLabeled(ctx, "Profile") {
		t.Fatal("Profile not clicked")
	}
	for _, want := range []string{"Security", "Edit@password"} {
		ex := tab.Expanders()
		if !slices.Contains(ex, want) {
			t.Fatalf("expanders %v, want %s", ex, want)
		}
		if !tab.ClickLabeled(ctx, want) {
			t.Fatalf("%s not clicked", want)
		}
		steps = append(steps, want)
	}
	if !tab.FindPasswordChange().Found {
		t.Fatal("the password form not found after the steps")
	}
	// Again, from the page as loaded.
	if err := tab.Navigate(ctx, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if !tab.Replay(ctx, steps) || !tab.FindPasswordChange().Found {
		t.Errorf("steps %v didn't replay", steps)
	}
}
