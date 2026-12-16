package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// menuPage is an app whose "Log Out" exists only once the account menu
// (an avatar button) is open, as React menus draw their items; the menu
// opens on pointerdown, as some menu libraries do. Beside it, a menu
// button named like harm, which mustn't be clicked.
const menuPage = `<html><body><header>
<button id="ws" aria-haspopup="menu" onclick="fetch('/clicked/delete-workspace')">Delete workspace</button>
<button class="search">Search</button>
<button aria-label="Account menu" aria-haspopup="menu" aria-expanded="false" id="avatar"><img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="24" height="24"></button>
</header><div id="menus"></div><script>
document.getElementById('avatar').addEventListener('pointerdown', () => {
  document.getElementById('menus').innerHTML = '<ul role="menu"><li><a role="menuitem" href="/profile">Profile</a></li>' +
    '<li><button role="menuitem" onclick="fetch(\'/api/logout\', {method: \'POST\'}).then(() => location.href = \'/login\')">Log Out</button></li></ul>';
});
</script></body></html>`

func TestSignOutInMenu(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/app":
			fmt.Fprint(w, menuPage)
		case "/plain":
			fmt.Fprint(w, `<html><body><button aria-haspopup="menu" aria-label="More options">⋯</button><p>Nothing to sign out of.</p></body></html>`)
		default:
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	}))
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

	if err := tab.Navigate(ctx, srv.URL+"/app"); err != nil {
		t.Fatal(err)
	}
	so, err := tab.ClickSignOut(ctx)
	if err != nil || so == nil {
		t.Fatalf("no sign-out found: %v", err)
	}
	if !strings.Contains(so.Control, "Log Out") {
		t.Errorf("control %q", so.Control)
	}
	mu.Lock()
	signedOut, harmed := hits["POST /api/logout"], hits["GET /clicked/delete-workspace"]
	mu.Unlock()
	if signedOut != 1 || harmed != 0 {
		t.Errorf("sign-out requests %d, delete-workspace clicks %d", signedOut, harmed)
	}

	if err := tab.Navigate(ctx, srv.URL+"/plain"); err != nil {
		t.Fatal(err)
	}
	if so, err := tab.ClickSignOut(ctx); err != nil || so != nil {
		t.Errorf("a page without a sign-out: %+v, %v", so, err)
	}
}
