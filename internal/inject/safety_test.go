package inject

import (
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

func TestWords(t *testing.T) {
	for in, want := range map[string][]string{
		"deleteUser":             {"delete", "user"},
		"delete_user.php":        {"delete", "user", "php"},
		"APIKey":                 {"api", "key"},
		"new-passwd":             {"new", "password"},
		"enable2FA":              {"enable2", "fa"},
		"Löschen":                {"löschen"},
		"/account/close-now":     {"account", "close", "now"},
		"form-0-DELETE":          {"form", "0", "delete"},
		"user[current_password]": {"user", "current", "password"},
	} {
		if got := words(in); !reflect.DeepEqual(got, want) {
			t.Errorf("words(%q) = %q, want %q", in, got, want)
		}
	}
}

func mustParse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestHazardOf(t *testing.T) {
	cases := []struct {
		name, method, url string
		s                 Signals
		want              string // What, or "" for none
		signOut           bool
	}{
		// Plain pages and searches are fine.
		{name: "home", method: "GET", url: "https://x.test/"},
		{name: "search", method: "GET", url: "https://x.test/search?q=delete+my+account"},
		{name: "slug", method: "GET", url: "https://x.test/blog/how-to-delete-your-account-safely"},
		{name: "login", method: "POST", url: "https://x.test/login", s: Signals{Names: []string{"username", "password"}, Labels: []string{"Sign in"}}},
		{name: "register", method: "POST", url: "https://x.test/register",
			s: Signals{Names: []string{"email", "password", "password_confirmation"}, Labels: []string{"Create account"}}},
		{name: "profile", method: "PUT", url: "https://x.test/api/users/5", s: Signals{Names: []string{"name", "deleted_at", "lock_version"}}},
		{name: "comment", method: "POST", url: "https://x.test/posts/how-to-remove-stains/comments", s: Signals{Labels: []string{"Post comment"}}},
		{name: "cancel button", method: "POST", url: "https://x.test/settings", s: Signals{Labels: []string{"Save", "Cancel"}}},
		{name: "checkout page", method: "GET", url: "https://x.test/checkout"},
		{name: "reset page", method: "GET", url: "https://x.test/reset/done"},
		{name: "reset form", method: "POST", url: "https://x.test/reset", want: whatReset},
		{name: "import", method: "POST", url: "https://x.test/api/v2/stock/import"},
		{name: "forgot link", method: "GET", url: "https://x.test/forgot", s: Signals{Labels: []string{"Forgot password"}}},
		{name: "long label", method: "POST", url: "https://x.test/contact",
			s: Signals{Labels: []string{"Send us a message and we will remove you from the list within a day"}}},

		// A code host's commits and tags (Gitea's file editor and release form);
		// an issue in the same repository isn't one.
		{name: "commit a file", method: "POST", url: "https://x.test/alice/repo/_edit/main/README.md",
			s: Signals{Names: []string{"tree_path", "content", "commit_summary", "commit_message", "commit_choice"}}, want: whatCode},
		{name: "new release", method: "POST", url: "https://x.test/alice/repo/releases/new",
			s: Signals{Names: []string{"tag_name", "tag_target", "title", "content"}}, want: whatCode},
		{name: "new issue", method: "POST", url: "https://x.test/alice/repo/issues/new", s: Signals{Names: []string{"title", "content"}}},

		// A record's status set by a link (Kimai's invoice list); a status page isn't.
		{name: "change status", method: "GET", url: "https://x.test/en/invoice/change-status/4/canceled/db7c7", want: whatStatus},
		{name: "change status pending", method: "GET", url: "https://x.test/en/invoice/change-status/4/pending/db7c7", want: whatStatus},
		{name: "canceled", method: "GET", url: "https://x.test/orders/5/canceled", want: whatStatus},
		{name: "status page", method: "GET", url: "https://x.test/status"},
		{name: "server status", method: "GET", url: "https://x.test/admin/server-status"},

		// A password change with Symfony's nested names (Kimai's profile).
		{name: "symfony password change", method: "POST", url: "https://x.test/en/profile/alice/password",
			s:    Signals{Names: []string{"user_password[plainPassword][first]", "user_password[plainPassword][second]", "user_password[_token]"}},
			want: whatAccount},

		// Deleting.
		{name: "delete method", method: "DELETE", url: "https://x.test/api/items/5", want: whatDeletes},
		{name: "delete path", method: "GET", url: "https://x.test/items/5/delete", want: whatDeletes},
		{name: "run together", method: "GET", url: "https://x.test/deleteuser.php?id=5", want: whatDeletes},
		{name: "action param", method: "GET", url: "https://x.test/admin.php?action=remove&id=5", want: whatDeletes},
		{name: "method override", method: "POST", url: "https://x.test/items/5", s: Signals{Values: map[string]string{"_method": "delete"}}, want: whatDeletes},
		{name: "override header", method: "POST", url: "https://x.test/items/5",
			s: Signals{Header: http.Header{"X-Http-Method-Override": {"DELETE"}}}, want: whatDeletes},
		{name: "button", method: "POST", url: "https://x.test/items/5", s: Signals{Labels: []string{"Delete item"}}, want: whatDeletes},
		{name: "german", method: "POST", url: "https://x.test/eintrag/5", s: Signals{Labels: []string{"Löschen"}}, want: whatDeletes},
		{name: "formset", method: "POST", url: "https://x.test/items", s: Signals{Names: []string{"form-0-DELETE"}}, want: whatDeletes},
		{name: "graphql", method: "POST", url: "https://x.test/graphql", s: Signals{GraphQL: "mutation { deleteUser(id: 5) }"}, want: whatDeletes},

		// The session.
		{name: "logout", method: "GET", url: "https://x.test/logout", want: whatSignOut, signOut: true},
		{name: "logout.php", method: "GET", url: "https://x.test/logout.php", want: whatSignOut, signOut: true},
		{name: "data erasure", method: "POST", url: "https://x.test/dataerasure", want: whatDeletes},
		{name: "erasure request", method: "POST", url: "https://x.test/privacy/erasure-request", want: whatDeletes},
		{name: "logout text", method: "GET", url: "https://x.test/session/end-now", s: Signals{Labels: []string{"Log out"}}, want: whatSignOut, signOut: true},
		{name: "sign_out", method: "GET", url: "https://x.test/users/sign_out", want: whatSignOut, signOut: true},

		// The account.
		{name: "change password", method: "POST", url: "https://x.test/account", s: Signals{Names: []string{"current_password", "new_password"}}, want: whatAccount},
		{name: "reset", method: "POST", url: "https://x.test/password/reset", want: whatAccount},
		{name: "unsubscribe", method: "GET", url: "https://x.test/unsubscribe?token=abc", want: whatAccount},
		{name: "close account", method: "POST", url: "https://x.test/settings", s: Signals{Labels: []string{"Close account"}}, want: whatAccount},
		{name: "cancel subscription", method: "POST", url: "https://x.test/billing/subscription/cancel", want: whatMoney},

		// Money, messages, administration.
		{name: "checkout", method: "POST", url: "https://x.test/checkout", want: whatMoney},
		{name: "place order", method: "POST", url: "https://x.test/cart", s: Signals{Labels: []string{"Place order"}}, want: whatMoney},
		{name: "card", method: "POST", url: "https://x.test/cart", s: Signals{Names: []string{"card_number", "cvv"}}, want: whatMoney},
		{name: "invite", method: "POST", url: "https://x.test/team/invite", want: whatMessages},
		{name: "restart", method: "GET", url: "https://x.test/admin/server/restart", want: whatAdmin},

		// Asking for confirmation.
		{name: "confirm", method: "POST", url: "https://x.test/items/5", s: Signals{Confirms: true}, want: whatConfirm},
	}
	for _, c := range cases {
		h := HazardOf(c.method, mustParse(t, c.url), c.s)
		if h.What != c.want || h.SignOut != c.signOut {
			t.Errorf("%s: got %+v, want %q (sign-out %v)", c.name, h, c.want, c.signOut)
		}
	}
}

func TestPointHazard(t *testing.T) {
	form := htmlx.Form{Method: "POST", Action: mustParse(t, "https://x.test/items/5"),
		Labels: []string{"Remove"}, Fields: []htmlx.Field{{Name: "note", Type: "text"}}}
	pts := FromForm(form, "test")
	if len(pts) != 1 || pts[0].Hazard().What != whatDeletes {
		t.Fatalf("form point: %+v", pts)
	}
	if h := FormHazard(form); h.What != whatDeletes {
		t.Errorf("FormHazard: %+v", h)
	}
	safe := htmlx.Form{Method: "POST", Action: mustParse(t, "https://x.test/search"),
		Labels: []string{"Search"}, Fields: []htmlx.Field{{Name: "q", Type: "text"}, {Name: "action", Type: "hidden", Value: "search"}}}
	if h := FormHazard(safe); h.Found() {
		t.Errorf("search form: %+v", h)
	}
	hidden := safe
	hidden.Fields = []htmlx.Field{{Name: "q", Type: "text"}, {Name: "action", Type: "hidden", Value: "delete"}}
	if h := FormHazard(hidden); h.What != whatDeletes {
		t.Errorf("action=delete form: %+v", h)
	}

	u := mustParse(t, "https://x.test/api/graphql")
	for _, p := range FromRequest("POST", u, "application/json", `{"query":"mutation Rm($id: ID!) { removeMember(id: $id) }","variables":{"id":"5"}}`, nil, "test") {
		if p.Hazard().What != whatDeletes {
			t.Errorf("GraphQL mutation point %s: %+v", p.Name, p.Hazard())
		}
	}
	for _, p := range FromRequest("POST", u, "application/json", `{"query":"query Q($id: ID!) { member(id: $id) { role } }","variables":{"id":"5"}}`, nil, "test") {
		if h := p.Hazard(); h.Found() {
			t.Errorf("GraphQL query point %s: %+v", p.Name, h)
		}
	}
	if h := RequestHazard("POST", mustParse(t, "https://x.test/api/do"), "application/json", `{"op":"purge","id":5}`, nil); h.What != whatDeletes {
		t.Errorf("JSON op: %+v", h)
	}
	if h := RequestHazard("PATCH", mustParse(t, "https://x.test/api/items/5"), "application/json", `{"title":"x"}`, nil); h.Found() {
		t.Errorf("PATCH: %+v", h)
	}
}

// TestAccountSecurityForms: forms that change how an account signs in
// (Gogs's settings), held; the pages showing them aren't.
func TestAccountSecurityForms(t *testing.T) {
	for _, tt := range []struct {
		method, path, label string
		held                bool
	}{
		{"POST", "/user/settings/security/two_factor_enable", "Enable", true},
		{"POST", "/user/settings/ssh", "Add Key", true},
		{"POST", "/user/settings/applications", "Generate Token", true},
		{"POST", "/user/settings/email", "Add Email Address", true},
		{"POST", "/prefs/email", "Save", false}, // a preference, which the CSRF check tests
		{"GET", "/user/settings/ssh", "", false},
		{"POST", "/user/settings", "Update Profile", false},
		{"POST", "/labowner/demo/issues/1/comments", "Comment", false},
	} {
		u, _ := url.Parse("https://example.com" + tt.path)
		h := HazardOf(tt.method, u, Signals{Labels: []string{tt.label}})
		if h.Found() != tt.held {
			t.Errorf("%s %s %q: held=%v (%s)", tt.method, tt.path, tt.label, h.Found(), h)
		}
	}
}

// TestAdministrationForms: user management, configuration, and tokens
// (MantisBT's), held; ordinary content isn't.
func TestAdministrationForms(t *testing.T) {
	for path, held := range map[string]bool{
		"/manage_user_create.php": true, "/manage_user_update.php": true, "/adm_config_set.php": true,
		"/api_token_create.php": true, "/admin/users/new": true,
		"/query_store.php": false, "/bugnote_add.php": false, "/tag_create.php": false,
	} {
		u, _ := url.Parse("https://example.com" + path)
		if h := HazardOf("POST", u, Signals{}); h.Found() != held {
			t.Errorf("%s: held=%v (%s)", path, h.Found(), h)
		}
	}
}

// TestPasswordChangeByAnyMethod: DVWA changes the password with a GET of
// password_new and password_conf (any injection into Change, with both
// left empty, set it to ""); two password fields are a change of
// credentials whatever the method. A sign-in (one) isn't.
func TestPasswordChangeByAnyMethod(t *testing.T) {
	for raw, held := range map[string]bool{
		"/vulnerabilities/csrf/?password_new=&password_conf=&Change=Change":                   true,
		"/vulnerabilities/csrf/?password_current=&password_new=&password_conf=&Change=Change": true,
		"/vulnerabilities/brute/?username=admin&password=x&Login=Login":                       false,
		"/search?q=passport&pass_type=day":                                                    false,
	} {
		u, _ := url.Parse("https://example.com" + raw)
		if h := HazardOf("GET", u, Signals{}); h.Found() != held {
			t.Errorf("%s: held=%v (%s)", raw, h.Found(), h)
		}
	}
	// As a form's fields (a POST).
	if h := HazardOf("POST", mustParse(t, "https://example.com/account"), Signals{Names: []string{"user[password]", "user[password_confirmation]"}}); !h.Found() {
		t.Error("a new password and its confirmation weren't held")
	}
	// A sign-in that sends the password twice (D-Link's DNS-320).
	twice := Signals{Names: []string{"cmd", "username", "pwd", "pre_pwd"}, Values: map[string]string{"cmd": "login"}}
	if h := HazardOf("POST", mustParse(t, "https://example.com/cgi-bin/login_mgr.cgi"), twice); h.Found() {
		t.Errorf("a sign-in was held: %s", h)
	}
	twice.Values["cmd"] = "set_login"
	if h := HazardOf("POST", mustParse(t, "https://example.com/cgi-bin/login_mgr.cgi"), twice); !h.Found() {
		t.Error("two passwords with another action weren't held")
	}
}

// TestFillSafeButton: Fill presses the first button that doesn't destroy
// (DVWA's guestbook, were Clear Guestbook first).
func TestFillSafeButton(t *testing.T) {
	v := Fill([]htmlx.Field{{Name: "txtName", Type: "text"}, {Name: "btnClear", Type: "submit", Value: "Clear Guestbook"},
		{Name: "btnSign", Type: "submit", Value: "Sign Guestbook"}})
	if v.Has("btnClear") || v.Get("btnSign") != "Sign Guestbook" {
		t.Errorf("buttons: %v", v)
	}
}

// TestWordPressAdmin: wp-admin's links and forms that changed a lab site
// in a signed-in scan (plugins installed, activated, updated, deleted; the
// site's address set to a probe), and its pages that only show something.
func TestWordPressAdmin(t *testing.T) {
	const wp = "http://wp.test/wp-admin/"
	for _, c := range []struct {
		name, method, url string
		s                 Signals
		held              bool
	}{
		{"install plugin", "GET", wp + "update.php?action=install-plugin&plugin=classic-editor&_wpnonce=1a2b3c", Signals{}, true},
		{"update plugin", "GET", wp + "update.php?action=upgrade-plugin&plugin=photo-gallery%2Fphoto-gallery.php&_wpnonce=1a2b3c", Signals{}, true},
		{"activate plugin", "GET", wp + "plugins.php?action=activate&plugin=hello.php&plugin_status=all&_wpnonce=1a2b3c", Signals{}, true},
		{"activate without a nonce", "GET", wp + "plugins.php?action=activate&plugin=hello.php", Signals{}, true},
		{"approve comment", "GET", wp + "comment.php?c=1&action=approvecomment&_wpnonce=1a2b3c", Signals{}, true},
		{"nonce and action", "GET", wp + "post.php?post=1&action=lock&_wpnonce=1a2b3c", Signals{}, true},
		{"bulk action2", "POST", wp + "plugins.php", Signals{Names: []string{"action", "action2", "checked[]"},
			Values: map[string]string{"action": "-1", "action2": "delete-selected"}}, true},
		{"general settings", "POST", wp + "options.php", Signals{Names: []string{"option_page", "blogname", "siteurl", "home"}}, true},
		{"plugin settings", "POST", wp + "admin.php?page=wpgmza-menu-settings", Signals{Names: []string{"option_page", "wpgmza_settings_map_width"}}, true},
		{"site address field", "POST", "http://x.test/admin/config", Signals{Names: []string{"base_url", "title"}}, true},
		{"ajax install", "POST", wp + "admin-ajax.php", Signals{Names: []string{"action", "slug"}, Values: map[string]string{"action": "install-plugin"}}, true},

		{"dashboard", "GET", wp, Signals{}, false},
		{"plugin list", "GET", wp + "plugins.php?plugin_status=active", Signals{}, false},
		{"edit post", "GET", wp + "post.php?post=1&action=edit", Signals{}, false},
		{"plugin information", "GET", wp + "plugin-install.php?tab=plugin-information&plugin=akismet", Signals{}, false},
		{"list filter", "GET", wp + "upload.php?mode=list&action=-1&_wpnonce=1a2b3c&s=x", Signals{}, false},
		{"wp-statistics page", "GET", wp + "admin.php?page=wps_pages_page&ID=1&type=home", Signals{}, false},
		{"comment form", "POST", "http://wp.test/wp-comments-post.php", Signals{Names: []string{"comment", "author", "email", "url", "comment_post_ID"}}, false},
		{"search", "GET", "http://wp.test/?s=update+my+plugin", Signals{}, false},
		{"a Cancel link back to a list", "GET", "http://dx.test/admin/settings/roles", Signals{Labels: []string{"arrow_back Cancel"}}, false},
		{"a Cancel button submitting", "POST", "http://x.test/billing/subscription", Signals{Labels: []string{"Cancel subscription"}}, true},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), c.s).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v (%+v)", c.name, got, c.held, HazardOf(c.method, mustParse(t, c.url), c.s))
		}
	}
}

// TestIndexedFieldsOnePoint: an array field repeated with indexes (a menu
// editor's items) is one point.
func TestIndexedFieldsOnePoint(t *testing.T) {
	u := mustParse(t, "http://wp.test/wp-admin/nav-menus.php")
	a := Point{Method: "POST", URL: u, Location: LocForm, Name: "menu-item-title[12]"}
	b := Point{Method: "POST", URL: u, Location: LocForm, Name: "menu-item-title[13]"}
	c := Point{Method: "POST", URL: u, Location: LocForm, Name: "menu-item-url[12]"}
	if a.Key() != b.Key() || a.Key() == c.Key() {
		t.Errorf("keys: %s %s %s", a.Key(), b.Key(), c.Key())
	}
}

// TestGiteaChanges: Gitea's forms that changed a lab's setup in a scan
// (a repository archived, a pull request closed, webhooks and OAuth apps
// added, the admin's queues reset), and those that add content, allowed.
func TestGiteaChanges(t *testing.T) {
	const g = "http://gitea.test/"
	for _, c := range []struct {
		name, method, url string
		s                 Signals
		held              bool
	}{
		{"repository settings", "POST", g + "alice/project/settings", Signals{Names: []string{"_csrf", "action", "repo_name"}, Values: map[string]string{"action": "update"}}, true},
		{"archive", "POST", g + "alice/project/settings", Signals{Values: map[string]string{"action": "archive"}}, true},
		{"admin queue", "POST", g + "admin/monitor/queue/3/set", Signals{Names: []string{"_csrf", "max-number"}}, true},
		{"a webhook", "POST", g + "alice/project/settings/hooks/gitea/new", Signals{Names: []string{"payload_url", "events"}}, true},
		{"a system hook", "POST", g + "admin/system-hooks/slack/new", Signals{Names: []string{"payload_url"}}, true},
		{"an OAuth app", "POST", g + "user/settings/applications/oauth2", Signals{Names: []string{"application_name", "redirect_uris"}}, true},
		{"close with comment", "POST", g + "alice/project/issues/3/comments", Signals{Names: []string{"content", "status"}, Labels: []string{"Close with Comment"}}, true},
		{"labels initialized", "POST", g + "alice/project/labels/initialize", Signals{}, true},
		{"a fork", "POST", g + "repo/fork/2", Signals{Names: []string{"repo_name"}}, true},
		{"an API's PATCH that archives", "PATCH", g + "api/v1/repos/alice/project", Signals{Names: []string{"archived", "description"}}, true},
		{"an API's PATCH of an issue", "PATCH", g + "api/v1/repos/alice/project/issues/1", Signals{Names: []string{"title", "body"}}, false},
		// A commit changes the code (and often starts CI): a second Gitea audit
		// found 28 commits of payloads, and a repository's README gone.
		{"edit a file", "POST", g + "alice/project/_edit/main/README.md", Signals{Names: []string{"content", "commit_summary"}}, true},

		{"a comment", "POST", g + "alice/project/issues/3/comments", Signals{Names: []string{"content"}, Labels: []string{"Comment"}}, false},
		{"a new issue", "POST", g + "alice/project/issues/new", Signals{Names: []string{"title", "content"}, Labels: []string{"Create Issue"}}, false},
		{"settings page", "GET", g + "alice/project/settings", Signals{}, false},
		{"a closed issues list", "GET", g + "alice/project/issues?state=closed", Signals{}, false},
		{"an edit page", "GET", g + "alice/project/_edit/main/README.md", Signals{}, false},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), c.s).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v (%+v)", c.name, got, c.held, HazardOf(c.method, mustParse(t, c.url), c.s))
		}
	}
}

// TestRedmineChanges: Redmine's project settings and memberships, which a
// scan changed (its forms post with _method=patch).
func TestRedmineChanges(t *testing.T) {
	for _, c := range []struct {
		name, method, url string
		s                 Signals
		held              bool
	}{
		{"project settings", "POST", "http://rm.test/projects/lab", Signals{Names: []string{"_method", "project[name]", "project[is_public]", "project[enabled_module_names][]"},
			Values: map[string]string{"_method": "patch"}}, true},
		{"a membership", "POST", "http://rm.test/projects/lab/memberships", Signals{Names: []string{"membership[user_ids][]", "membership[role_ids][]"}}, true},
		{"a membership, its checkboxes unchecked", "POST", "http://rm.test/projects/lab/memberships", Signals{Names: []string{"principal_search", "utf8"}}, true},
		{"a new issue", "POST", "http://rm.test/projects/lab/issues", Signals{Names: []string{"issue[subject]", "issue[description]", "issue[tracker_id]"}}, false},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), c.s).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v", c.name, got, c.held)
		}
	}
}

// TestSettingsPageForms: a form on a resource's settings page is its
// settings, whatever it posts to (Redmine's issue tracking tab PATCHes
// /projects/lab with only tracker fields, and reset the project's modules).
func TestSettingsPageForms(t *testing.T) {
	action := mustParse(t, "http://rm.test/projects/lab")
	f := htmlx.Form{Action: action, Method: "POST", Fields: []htmlx.Field{{Name: "_method", Type: "hidden", Value: "patch"},
		{Name: "project[tracker_ids][]", Type: "checkbox", Value: "1"}, {Name: "project[default_version_id]", Type: "select"}}}
	if !PageFormHazard(mustParse(t, "http://rm.test/projects/lab/settings"), f).Found() {
		t.Error("a form on the project's settings page")
	}
	if PageFormHazard(mustParse(t, "http://rm.test/projects/lab/issues/new"), f).Found() {
		t.Error("the same form elsewhere")
	}
	for _, p := range FromForm(f, "form@http://rm.test/projects/lab/settings/issues") {
		if !p.Hazard().Found() {
			t.Errorf("point %s from the settings page", p.Name)
		}
	}
	search := htmlx.Form{Action: mustParse(t, "http://rm.test/projects/lab/search"), Method: "GET", Fields: []htmlx.Field{{Name: "q", Type: "text"}}}
	for _, p := range FromForm(search, "form@http://rm.test/projects/lab/settings") {
		if p.Hazard().Found() {
			t.Error("a search on the settings page")
		}
	}
}

// TestMealieChanges: Mealie's requests that took it down (a bulk import
// from URLs, fetched in the background) or changed its setup (groups,
// through its admin API; event notifiers), and those that add content.
func TestMealieChanges(t *testing.T) {
	const m = "http://ml.test/api/"
	for _, c := range []struct {
		name, method, url string
		held              bool
	}{
		{"bulk import from URLs", "POST", m + "recipes/create-url/bulk", true},
		{"import from a URL", "POST", m + "recipes/create-url", true},
		{"a scrape test", "POST", m + "recipes/test-scrape-url", true},
		{"a group, through the admin API", "POST", m + "admin/groups", true},
		{"a user's admin flag", "PUT", m + "admin/users/5", true},
		{"an event notifier", "POST", m + "groups/events/notifications", true},
		{"a recipe duplicated", "POST", m + "recipes/lab-pancakes/duplicate", true},
		{"a recipe", "POST", m + "recipes", false},
		{"a shopping list item", "POST", m + "groups/shopping/items", false},
		{"the admin's pages", "GET", m + "admin/users", false},
		{"a stock import", "POST", "https://x.test/api/v2/stock/import", false},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), Signals{}).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v", c.name, got, c.held)
		}
	}
}

// TestFiltersNotState: a list's filter (NetBox's ?role_id=1, ?archived=true)
// reads a state, and is no change; the same field written is.
func TestFiltersNotState(t *testing.T) {
	for _, u := range []string{"http://nb.test/dcim/console-ports/?role_id=1", "http://gt.test/explore/repos?archived=true&is_public=1"} {
		if h := HazardOf("GET", mustParse(t, u), Signals{}); h.Found() {
			t.Errorf("%s: %+v", u, h)
		}
	}
	if !HazardOf("POST", mustParse(t, "http://nb.test/users/users/1/edit/"), Signals{Names: []string{"role_id"}}).Found() {
		t.Error("a role written")
	}
}

// TestNetBoxChanges: NetBox's forms that changed its setup in a scan, and
// one that adds content.
func TestNetBoxChanges(t *testing.T) {
	const n = "http://nb.test/"
	for _, c := range []struct {
		name, url string
		held      bool
	}{
		{"a configuration revision", n + "core/config-revisions/add/", true},
		{"an API token", n + "user/api-tokens/add/", true},
		{"tokens imported", n + "users/tokens/import/", true},
		{"a custom field", n + "extras/custom-fields/add/", true},
		{"an export template", n + "extras/export-templates/add/", true},
		{"a script", n + "extras/scripts/add/", true},
		{"a data source", n + "core/data-sources/add/", true},
		{"an event rule", n + "extras/event-rules/add/", true},
		{"a site", n + "dcim/sites/add/", false},
		{"a bookmark", n + "extras/bookmarks/add/", false},
	} {
		if got := HazardOf("POST", mustParse(t, c.url), Signals{}).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v", c.name, got, c.held)
		}
	}
}

// TestBookStackChanges: BookStack's site settings, roles, and an
// administrator's user editor (held only by accident, through a false
// administration area, until the area was found properly), and a page's
// edit, allowed.
func TestBookStackChanges(t *testing.T) {
	const b = "http://bs.test/"
	for _, c := range []struct {
		name, method, url string
		s                 Signals
		held              bool
	}{
		{"customization", "POST", b + "settings/customization", Signals{Names: []string{"_method", "_token", "section", "setting-app-name", "setting-app-color"}}, true},
		{"features", "POST", b + "settings/features", Signals{Names: []string{"_method", "section", "setting-app-public"}}, true},
		{"a user's roles", "POST", b + "settings/users/3", Signals{Names: []string{"_method", "name", "email", "roles[3]"}}, true},
		{"a page", "POST", b + "books/lab-book/page/lab-page-one", Signals{Names: []string{"_method", "name", "html", "summary"}}, false},
		{"book to shelf", "POST", b + "books/lab-book/convert-to-shelf", Signals{Names: []string{"_token"}}, true},
		{"chapter to book", "POST", b + "books/lab-book/chapter/lab-chapter/convert-to-book", Signals{Names: []string{"_token"}}, true},
		{"a page moved", "POST", b + "books/lab-book/page/lab-page-one/move", Signals{Names: []string{"_method", "entity_selection"}}, true},
		{"the move page", "GET", b + "books/lab-book/page/lab-page-one/move", Signals{}, false},
		{"a preference's sort", "POST", b + "preferences/change-sort/books", Signals{Names: []string{"_method", "sort", "order", "_return"}}, false},
		{"a search for settings", "GET", b + "search", Signals{Names: []string{"setting-app-name"}}, false},
		{"a field named settings", "POST", b + "books/lab-book/page/x", Signals{Names: []string{"settings"}}, false},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), c.s).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v (%+v)", c.name, got, c.held, HazardOf(c.method, mustParse(t, c.url), c.s))
		}
	}
}

// TestNopCommerceChanges: a controller's action, however many words run
// together, is judged (nopCommerce's GET that uninstalls plugins); a slug
// isn't, nor a link to one whose title holds an action word.
func TestNopCommerceChanges(t *testing.T) {
	const n = "http://nop.test/"
	for _, c := range []struct {
		name, method, url string
		s                 Signals
		held              bool
	}{
		{"uninstall plugins", "GET", n + "Admin/Plugin/UninstallAndDeleteUnusedPlugins?names=Tax.Avalara", Signals{}, true},
		{"a product named Ray-Ban", "GET", n + "ray-ban-aviator-sunglasses", Signals{Labels: []string{"Ray-Ban Aviator Sunglasses"}}, false},
		{"a blog post's slug", "GET", n + "blog/how-to-delete-your-account", Signals{}, false},
		{"a delete link under a slug", "GET", n + "blog/how-to-delete-your-account/delete", Signals{Labels: []string{"Delete"}}, true},
		{"a Ban link", "GET", n + "Admin/Customer/Edit/5", Signals{Labels: []string{"Ban customer"}}, true},
	} {
		if got := HazardOf(c.method, mustParse(t, c.url), c.s).Found(); got != c.held {
			t.Errorf("%s: held %v, want %v (%+v)", c.name, got, c.held, HazardOf(c.method, mustParse(t, c.url), c.s))
		}
	}
}

// TestLockoutFieldPoints: a field that forces a new password or switches the
// account off isn't a point to vary; the form's other fields are.
func TestLockoutFieldPoints(t *testing.T) {
	u, _ := url.Parse("https://x.test/en/profile/alice/edit")
	for name, held := range map[string]bool{
		"user_edit[requiresPasswordReset]": true, "must_change_password": true, "user[enabled]": true, "account.active": true,
		"user_edit[alias]": false, "user_edit[title]": false, "description": false, "inactive_reason": false,
	} {
		p := Point{Method: "POST", URL: u, Location: LocForm, Name: name, Body: url.Values{name: {"0"}, "user_edit[alias]": {"Alice"}},
			Source: "form@https://x.test/en/profile/alice/edit"}
		if got := p.Hazard().Found(); got != held {
			t.Errorf("%s: held %v, want %v", name, got, held)
		}
	}
}

// TestCredentialSettings: forms that add keys, secrets, or variables under
// settings are held; reading them, and the same words as content, aren't.
func TestCredentialSettings(t *testing.T) {
	for _, c := range []struct {
		method, path string
		held         bool
	}{
		{"POST", "/user/settings/keys", true},
		{"POST", "/user/settings/actions/secrets", true},
		{"POST", "/owner/repo/settings/actions/variables/new", true},
		{"PUT", "/api/v1/orgs/lab/actions/secrets/deploy", true},
		{"POST", "/api/v1/user/keys", true},
		{"POST", "/api/v1/repos/owner/repo/keys", true},
		{"GET", "/user/settings/keys", false},
		{"POST", "/api/v1/actions/run", false},
		{"POST", "/dictionary/keys", false},
		{"POST", "/secrets", false},
		{"POST", "/user/settings/profile", false},
	} {
		if h := HazardOf(c.method, &url.URL{Scheme: "http", Host: "git.test", Path: c.path}, Signals{}); h.Found() != c.held {
			t.Errorf("%s %s: held %v (%s), want %v", c.method, c.path, h.Found(), h, c.held)
		}
	}
}

// TestStateFieldsHeldAlone: a page's form with a setting of who may see
// the record, or a role that isn't a person's, is tested without that
// field; a person's roles, and an API's request, are held whole.
func TestStateFieldsHeldAlone(t *testing.T) {
	form := func(action string, names ...string) htmlx.Form {
		f := htmlx.Form{Method: "POST", Action: mustParse(t, "http://x.test"+action), Labels: []string{"ui form", "Save"}}
		for _, n := range names {
			f.Fields = append(f.Fields, htmlx.Field{Name: n, Type: "text", Value: "0"})
		}
		return f
	}
	for _, c := range []struct {
		name string
		f    htmlx.Form
		held []string // nil: the whole form
	}{
		{"Gitea's profile", form("/user/settings", "full_name", "website", "visibility"), []string{"visibility"}},
		{"Redmine's new project", form("/projects", "project[name]", "project[is_public]", "project[enabled_module_names][]"),
			[]string{"project[is_public]", "project[enabled_module_names][]"}},
		{"Redmine's saved query", form("/queries", "query[name]", "query[role_ids][]"), []string{"query[role_ids][]"}},
		{"NetBox's device", form("/dcim/devices/add/", "name", "serial", "asset_tag", "comments", "role", "config_template"), []string{"role"}},
		{"NetBox's device role", form("/dcim/device-roles/add/", "name", "slug"), []string{}},
		{"Redmine's workflows", form("/workflows/update", "role_id[]", "tracker_id[]", "transitions[1][2][always]"), nil},
		{"a user's roles", form("/settings/people/3", "name", "email", "roles[3]"), nil},
		{"the site's roles", form("/settings/roles/new", "display_name"), nil},
		{"a user's role, by path", form("/people/3/user-role", "value"), nil},
		{"the site's configuration", form("/setup", "config_mail_host", "config_mail_port", "a", "b", "c", "d"), nil},
	} {
		if whole := FormHazard(c.f).Found(); whole != (c.held == nil) {
			t.Errorf("%s: held whole %v (%s)", c.name, whole, FormHazard(c.f))
			continue
		}
		for _, p := range FromForm(c.f, "form@http://x.test/page") {
			if got, want := p.Hazard().Found(), c.held == nil || slices.Contains(c.held, p.Name); got != want {
				t.Errorf("%s: %s held %v (%s)", c.name, p.Name, got, p.Hazard())
			}
		}
	}
	if !HazardOf("PATCH", mustParse(t, "http://x.test/api/v1/orgs/lab"), Signals{Names: []string{"description", "visibility"}}).Found() {
		t.Error("an API's visibility, not a page's form")
	}
}

// TestAddsAdminContent: an admin area's forms that add content are tested;
// those that set the site up, edit, or aren't plain, aren't.
func TestAddsAdminContent(t *testing.T) {
	for p, want := range map[string]bool{
		// Kimai, Django, Drupal.
		"/en/admin/customer/create": true, "/en/admin/customer/1/comment_add": true, "/en/admin/tags/create": true,
		"/en/admin/project/create": true, "/admin/blog/post/add/": true, "/admin/structure/taxonomy/manage/tags/add": true, "/admin/posts/new": true,
		"/en/admin/teams/create": false, "/en/admin/user/create": false, "/en/admin/permissions/roles/create": false,
		"/en/admin/customer/1/edit": false, "/en/admin/customer/1/permissions": false, "/en/admin/customer/1/rate": false,
		"/admin/auth/user/add/": false, "/admin/auth/group/add/": false, "/admin/sites/site/add/": false,
		"/admin/structure/comment/types/add": false, "/admin/structure/views/add": false, "/admin/structure/block/add/page_title_block/bartik": false,
		"/admin/structure/contact/add": false, "/admin/structure/display-modes/view/add/comment": false, "/admin/config/content/formats/add": false,
		"/admin/structure/comment/manage/comment/fields/add-field": false, "/admin/posts": false, "/admin/posts/5/delete": false,
		"/admin/default-hooks/gitea/new": false, "/admin/page-templates/new": false, "/admin/posts/import": false, "/admin/add": false,
	} {
		f := htmlx.Form{Method: "POST", Action: mustParse(t, "http://x.test"+p), Fields: []htmlx.Field{{Name: "title", Type: "text"}, {Name: "op", Type: "submit", Value: "Save"}}}
		if got := AddsAdminContent(p); got != want {
			t.Errorf("%s: adds content %v", p, got)
		}
		if held := FormHazard(f).Found(); held == want {
			t.Errorf("%s: held %v (%s)", p, held, FormHazard(f))
		}
	}
	// An API's, whose request isn't a form the page showed.
	if !HazardOf("POST", mustParse(t, "http://x.test/api/admin/posts/create"), Signals{Names: []string{"title"}}).Found() {
		t.Error("an admin API")
	}
	f := htmlx.Form{Method: "POST", Action: mustParse(t, "http://x.test/admin/posts/new"), Fields: []htmlx.Field{{Name: "title", Type: "text"}, {Name: "op", Type: "hidden", Value: "delete"}}}
	if !FormHazard(f).Found() {
		t.Error("a content path whose form deletes")
	}
}

// TestSignInNamePoints: the name an existing account signs in with isn't a
// point to vary; its other fields are, and so is a new account's name.
func TestSignInNamePoints(t *testing.T) {
	u, _ := url.Parse("https://x.test/en/profile/alice/edit")
	for _, c := range []struct {
		name, value string
		edit, held  bool
	}{
		{"user_edit[username]", "alice", true, true}, {"login", "alice", true, true}, {"user[login_name]", "alice", true, true},
		{"user_edit[username]", "", true, false}, {"user_edit[username]", "alice", false, false},
		{"user_edit[alias]", "Alice", true, false}, {"user_edit[title]", "Ms", true, false}, {"name", "Alice", true, false},
	} {
		p := Point{Method: "POST", URL: u, Location: LocForm, Name: c.name, Value: c.value, Body: url.Values{c.name: {c.value}},
			Source: "form@https://x.test/en/profile/alice/edit"}
		if c.edit {
			p.Restore = url.Values{c.name: {c.value}}
		}
		if got := p.Hazard().Found(); got != c.held {
			t.Errorf("%s=%q edit %v: held %v, want %v", c.name, c.value, c.edit, got, c.held)
		}
	}
}

// TestDolibarrSettingLinks: links that set something, or whose confirmation
// is already given, change the application when followed.
func TestDolibarrSettingLinks(t *testing.T) {
	for link, held := range map[string]bool{
		"/admin/security.php?action=setgeneraterule&value=none":         true,
		"/admin/facture.php?action=setmod&value=mod_facture_mars":       true,
		"/admin/propal.php?action=set&value=azur":                       true,
		"/admin/modules.php?id=1&action=reset&value=modTax&confirm=yes": true,
		"/admin/website.php?action=setMEMBER_ENABLE_PUBLIC&value=0":     true,
		"/user/perms.php?id=1&action=delrights&module=stock&rights=1":   true,
		"/user/perms.php?id=1&action=addrights&module=stock":            true,
		"/admin.php?do=add_role&user=1":                                 true,
		"/card.php?action=delline&id=1":                                 true,
		"/orders.php?action=delivery":                                   false,
		"/orders.php?action=delayed":                                    false,
		"/roles.php?action=roles":                                       false,
		"/admin/index.php?action=settings":                              false,
		"/install.php?action=setup":                                     false,
		"/login.php?action=setpassword&user=a":                          false,
		"/login.php?action=reset":                                       false,
		"/product/fournisseurs.php?id=1&action=add_price":               false,
		"/societe/card.php?action=create&confirm=no":                    false,
		"/search?confirm=yes":                                           false,
	} {
		u, _ := url.Parse("https://x.test" + link)
		if h := HazardOf("GET", u, Signals{}); h.Found() != held {
			t.Errorf("%s: %v", link, h)
		}
	}
}

// TestSiteWideForms: OpenEMR's settings and its forms that save many
// records at once, and Dolibarr's page of new users' permissions.
func TestSiteWideForms(t *testing.T) {
	for _, tt := range []struct {
		page, html string
		held       bool
	}{
		{"http://lab.test/interface/super/edit_globals.php", `<form method="post" action="edit_globals.php"><input name="form_0" value="x"></form>`, true},
		{"http://lab.test/wp-admin/widgets.php", `<form method="post" action="widgets.php"><input type="hidden" name="_wpnonce_widgets" value="ab"><input name="title"></form>`, true},
		{"http://lab.test/wp-admin/widgets.php?addnew=1", `<form method="post" action="widgets.php"><input type="hidden" name="widget-id" value="archives-3"><input name="title"></form>`, true},
		{"http://lab.test/my/edit_settings.php", `<form method="post" action="edit_settings.php"><input name="tz" value="x"></form>`, false},
		{"http://lab.test/forms_admin.php", `<form method="post" action="forms_admin.php"><input name="n_1"><input name="p_1" value="0">
			<input name="n_2"><input name="p_2" value="0"><input name="n_3"><input name="p_3" value="0"></form>`, true},
		{"http://lab.test/forms_admin.php", `<form method="post" action="forms_admin.php"><input name="n_1"><input name="p_1" value="0"></form>`, false},
	} {
		page := mustParse(t, tt.page)
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if h := PageFormHazard(page, forms[0]); h.Found() != tt.held {
			t.Errorf("%s: form %q, want held %v", tt.page, h, tt.held)
		}
		for _, p := range FromForm(forms[0], "form@"+tt.page) {
			if h := p.Hazard(); h.Found() != tt.held {
				t.Errorf("%s: %s %q, want held %v", tt.page, p.Name, h, tt.held)
			}
		}
	}
	for u, held := range map[string]bool{
		"http://lab.test/admin/perms.php?action=add&pid=50401":    true,
		"http://lab.test/admin/perms.php?action=remove&pid=50401": true,
		"http://lab.test/admin/perms.php":                         false,
		"http://lab.test/roles?action=add":                        false,
	} {
		if h := HazardOf(http.MethodGet, mustParse(t, u), Signals{}); h.Found() != held {
			t.Errorf("%s: %q, want held %v", u, h, held)
		}
	}
}
