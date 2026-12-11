package facts

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func adminPage(t *testing.T, raw, body string) *httpx.Exchange {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &httpx.Exchange{Request: &http.Request{Method: http.MethodGet, URL: u}, Response: &http.Response{StatusCode: 200,
		Header: http.Header{"Content-Type": {"text/html"}}}, Body: []byte(body)}
}

// TestAdminArea: Redmine's administration, linked as "Administration"
// from its menu: the pages its hub links to (not the site's navigation)
// are its area, where requests other than GET are held.
func TestAdminArea(t *testing.T) {
	const nav = `<a href="/">Home</a><a href="/my/page">My page</a><a href="/projects">Projects</a><a href="/admin" title="Administration">Administration</a>`
	root := adminPage(t, "http://rm.test/", "<html>"+nav+"<h1>Home</h1></html>")
	env := &engine.Env{Target: root.Request.URL, KB: engine.NewKB()}
	engine.Set(env.KB, Root, root)
	engine.Append(env.KB, Pages, root,
		adminPage(t, "http://rm.test/admin", "<html>"+nav+`<a href="/settings">Settings</a><a href="/trackers">Trackers</a>`+
			`<a href="/users">Users</a><a href="/admin/projects">Projects</a></html>`),
		adminPage(t, "http://rm.test/projects/lab", "<html>"+nav+"<h1>Lab</h1></html>"))
	for _, c := range []struct {
		method, url string
		in          bool
	}{
		{"POST", "http://rm.test/settings/edit", true},
		{"POST", "http://rm.test/trackers", true},
		{"POST", "http://rm.test/users/2", true},
		{"POST", "http://rm.test/admin/projects/lab/archive", true},
		{"GET", "http://rm.test/settings", false},
		{"POST", "http://rm.test/projects/lab/issues", false},
		{"POST", "http://rm.test/my/account", false},
	} {
		u, _ := url.Parse(c.url)
		if _, in := InAdminArea(env, c.method, u); in != c.in {
			t.Errorf("%s %s: in the admin area %v, want %v (%+v)", c.method, c.url, in, c.in, AdminArea(env))
		}
	}
	env.Settings.Destructive = true
	u, _ := url.Parse("http://rm.test/settings/edit")
	if _, in := InAdminArea(env, "POST", u); in {
		t.Error("held with --destructive")
	}
}

// TestRecordPath: a record named Admin (a user's profile, a role) isn't
// the administration.
func TestRecordPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/user/admin": true, "/settings/roles/1": true, "/users/admin/": true, "/tags/admin": true,
		"/admin": false, "/admin/": false, "/wp-admin/": false, "/site/administration": false, "/ghost/#/settings": false,
	} {
		if got := recordPath(p); got != want {
			t.Errorf("recordPath(%q) = %v", p, got)
		}
	}
}
