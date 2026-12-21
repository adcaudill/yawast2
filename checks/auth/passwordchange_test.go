package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestPasswordChangeFixtures classifies real applications' pages, captured
// signed in from test/labs/password-policy and test/labs/wordpress, at the
// URLs they were served from.
func TestPasswordChangeFixtures(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		file, url string
		flagged   []string // the actions of the forms flagged
	}{
		// No current password.
		{"wordpress-profile", "http://127.0.0.1:8971/wp-admin/profile.php", []string{"/wp-admin/profile.php"}},
		{"joomla-profile-edit", "http://127.0.0.1:8905/index.php?option=com_users&view=profile&layout=edit", []string{"/index.php/component/users/profile"}},
		// DVWA's CSRF page: a GET of password_new and password_conf.
		{"dvwa-csrf", "http://127.0.0.1:8671/vulnerabilities/csrf/", []string{"/vulnerabilities/csrf/"}},
		{"bookstack-my-account-auth", "http://127.0.0.1:9006/my-account/auth", []string{"/my-account/auth/password"}},
		// An administrator setting another account's password (with its
		// roles): BookStack's user editor.
		{"bookstack-admin-user-edit", "http://127.0.0.1:9006/settings/users/3", nil},
		// An administrator editing another account, named in the query
		// (WordPress's user editor, with its role).
		{"wordpress-user-edit", "http://127.0.0.1:9018/wp-admin/user-edit.php?user_id=2&wp_http_referer=%2Fwp-admin%2Fusers.php", nil},
		// An administrator adding an account: Django admin (Paperless-ngx).
		{"django-admin-user-add", "http://127.0.0.1:9027/admin/auth/user/add/", nil},
		// Asks for it.
		{"gitea-account", "http://127.0.0.1:8900/user/settings/account", nil},
		{"django-password-change", "http://127.0.0.1:8903/accounts/password/change/", nil},
		{"devise-edit", "http://127.0.0.1:8904/users/edit", nil},
		{"moodle-change-password", "http://127.0.0.1:8906/login/change_password.php", nil},
		// The current one named plainly: password, new_password, new_password_confirmation.
		{"redmine-my-password", "http://127.0.0.1:8999/my/password", nil},
		// One-time flows.
		{"devise-reset", "http://127.0.0.1:8904/users/password/edit?reset_password_token=abcdef0123456789", nil},
		{"keycloak-update-password", "http://127.0.0.1:8902/realms/default/login-actions/required-action?execution=UPDATE_PASSWORD&client_id=account-console", nil},
		{"django-reset-key", "http://127.0.0.1:8903/accounts/password/reset/key/2-set-password/", nil},
		// Registration.
		{"gitea-signup", "http://127.0.0.1:8900/user/sign_up", nil},
		{"django-signup", "http://127.0.0.1:8903/accounts/signup/", nil},
		{"devise-signup", "http://127.0.0.1:8904/users/sign_up", nil},
	} {
		body, err := os.ReadFile("testdata/passwordchange/" + tt.file + ".html")
		if err != nil {
			t.Fatal(err)
		}
		page, _ := url.Parse(tt.url)
		_, forms := htmlx.Parse(page, body)
		var got []string
		for _, f := range forms {
			if c := classifyPasswordForm(page, f); c.flag {
				got = append(got, f.Action.Path)
			}
		}
		if strings.Join(got, " ") != strings.Join(tt.flagged, " ") {
			t.Errorf("%s: flagged %v, want %v", tt.file, got, tt.flagged)
		}
	}
}

// TestPasswordChange runs the check on a crawled site: one finding per
// form, with the page as evidence, and no requests of its own.
func TestPasswordChange(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/account/password">Password</a><a href="/account/password-safe">Password (safe)</a><a href="/reset?token=abc">Reset</a>`)
		case "/account/password":
			fmt.Fprint(w, `<form method="post" action="/account/password"><input type="hidden" name="csrf_token" value="x">`+
				`<label for="np">New password</label><input type="password" id="np" name="new_password">`+
				`<label for="cp">Confirm</label><input type="password" id="cp" name="confirm_password"><button>Save</button></form>`)
		case "/account/password-safe":
			fmt.Fprint(w, `<form method="post" action="/account/password-safe"><input type="password" name="pw0" aria-label="Current password">`+
				`<input type="password" name="new_password"><input type="password" name="confirm_password"><button>Save</button></form>`)
		case "/reset":
			fmt.Fprint(w, `<form method="post" action="/reset"><input type="hidden" name="token" value="abc">`+
				`<input type="password" name="new_password"><input type="password" name="confirm_password"><button>Save</button></form>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2})
	mu.Lock()
	before := requests
	mu.Unlock()
	check := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, PasswordChange{})
	mu.Lock()
	after := requests - before
	mu.Unlock()
	if len(check.Findings) != 1 {
		t.Fatalf("findings: %v", check.Findings)
	}
	f := check.Findings[0]
	if f.RuleID != rulePasswordChangeNoCurrent || !strings.HasSuffix(f.Location.URL, "/account/password") ||
		f.Evidence.Data["password_fields"] != "new_password, confirm_password" || f.Evidence.Response == nil {
		t.Errorf("finding: %+v", f)
	}
	if after != before {
		t.Errorf("the check made requests of its own: %d with it, %d without", after, before)
	}
}
