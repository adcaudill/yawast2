package web

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestPasswordShown(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		f    htmlx.Field
		want bool
	}{
		{htmlx.Field{Name: "password", Type: "text"}, true},
		{htmlx.Field{Name: "user[password]", Type: "text"}, true},
		{htmlx.Field{Name: "new_password_confirmation", Type: "text"}, true},
		{htmlx.Field{Name: "pwd", Type: "text"}, true},
		{htmlx.Field{Name: "pass", Type: "text"}, true},
		{htmlx.Field{Name: "secret", Type: "text", Autocomplete: "new-password"}, true},
		{htmlx.Field{Name: "Passwort", Type: "text"}, true},
		{htmlx.Field{Name: "password", Type: "password"}, false},
		{htmlx.Field{Name: "password", Type: "hidden"}, false},
		{htmlx.Field{Name: "password", Type: "text", ReadOnly: true}, false},
		{htmlx.Field{Name: "password_hint", Type: "text"}, false},
		{htmlx.Field{Name: "reset_password_token", Type: "text"}, false},
		{htmlx.Field{Name: "passwordless", Type: "text"}, false},
		{htmlx.Field{Name: "passenger", Type: "text"}, false},
		{htmlx.Field{Name: "compass", Type: "text"}, false},
		// A password policy's settings (OpenProject's administration).
		{htmlx.Field{Name: "settings[password_days_valid]", Type: "text"}, false},
		{htmlx.Field{Name: "settings[password_count_former_banned]", Type: "text"}, false},
		{htmlx.Field{Name: "settings[password_min_adhered_rules]", Type: "text"}, false},
		// A post's password, shown to its editors (WordPress's quick edit).
		{htmlx.Field{Name: "post_password", Type: "text"}, false},
		{htmlx.Field{Name: "username", Type: "text", Autocomplete: "username"}, false},
	} {
		if got := passwordShown(c.f); got != c.want {
			t.Errorf("%+v: got %v", c.f, got)
		}
	}
}

func TestPasswordShownFinding(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			fmt.Fprint(w, `<html><body><form method="post" action="/login"><input name="user">
<input type="text" name="password"><input type="submit"></form></body></html>`)
		case "/safe":
			fmt.Fprint(w, `<html><body><form method="post"><input name="user"><input type="password" name="password">
<input type="text" name="password_hint"></form></body></html>`)
		default:
			fmt.Fprint(w, `<html><body><a href="/login">Sign in</a> <a href="/safe">Safe</a></body></html>`)
		}
	})
	rep := scan(t, h, false, Content{})
	fs := rules(rep)[rulePasswordShown]
	var at []string
	for _, f := range fs {
		at = append(at, f.Location.URL+" "+f.Location.Parameter)
	}
	if len(fs) != 1 || !slices.ContainsFunc(at, func(s string) bool { return len(s) > 0 && s[len(s)-15:] == "/login password" }) {
		t.Fatalf("%v", at)
	}
}

// TestPasswordShownCSS: a text field masked by CSS is reported tentative.
func TestPasswordShownCSS(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><form><input type="text" style="-webkit-text-security: disc" name="password" autocomplete="new-password"></form></body></html>`)
	})
	fs := rules(scan(t, h, false, Content{}))[rulePasswordShown]
	if len(fs) != 1 || fs[0].Confidence != finding.ConfidenceTentative {
		t.Fatalf("%+v", fs)
	}
}

// TestGetStateChange: a form that deletes, sent with GET, is reported; a
// search form, and the same form sent with POST, aren't.
func TestGetStateChange(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>
<form method="get" action="/items/delete"><input name="id" value="7"><button>Delete item</button></form>
<form method="get" action="/search"><input name="q"><button>Search</button></form>
<form method="post" action="/items/remove"><input name="id" value="7"><button>Delete item</button></form>
<form method="get" action="/wp-admin/edit-comments.php"><input type="hidden" name="_wpnonce" value="abc123"><select name="action"><option value="delete">Delete permanently</option></select><button>Apply</button></form>
</body></html>`)
	})
	fs := rules(scan(t, h, false, Content{}))[ruleGetStateChange]
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/items/delete") {
		t.Fatalf("%+v", fs)
	}
}

// TestSecretFields: secret fields with values are found, by path, and
// masked in the evidence; a password field alone and empty values aren't.
func TestSecretFields(t *testing.T) {
	t.Parallel()
	got := secretFields([]byte(`{"user":{"name":"ann","password_hash":"$2b$12$abcdefghijk","totp_secret":"JBSWY3DPEHPK3PXP"},
		"items":[{"salt":"9f8e7d6c"}],"password":"","client_secret":""}`))
	if fmt.Sprint(got) != "[items[].salt user.password_hash user.totp_secret]" {
		t.Errorf("%v", got)
	}
	if m := maskSecretFields(`{"password_hash": "$2b$12$abc", "x": 1}`); m != `{"password_hash": "[masked]", "x": 1}` {
		t.Errorf("%s", m)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/me" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"name":"ann","password_hash":"$2b$12$abcdefghijk"}`)
			return
		}
		fmt.Fprint(w, `<html><body><a href="/api/me">me</a></body></html>`)
	})
	fs := rules(scan(t, h, false, Content{}))[ruleSecretField]
	if len(fs) != 1 || strings.Contains(fs[0].Evidence.Response.Body, "abcdefghijk") {
		t.Fatalf("%+v", fs)
	}
}

// TestDefaultPage: a server's default page is reported, an ordinary page
// isn't.
func TestDefaultPage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ body, want string }{
		{`<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>`, "nginx"},
		{`<html><body><h1>It works!</h1></body></html>`, "Apache httpd"},
		{`<html><head><title>IIS Windows Server</title></head><body><img src="iisstart.png"></body></html>`, "IIS"},
		{`<html><head><title>Acme</title></head><body><h1>Welcome to Acme</h1></body></html>`, ""},
	} {
		if got := defaultPage([]byte(c.body)); got != c.want {
			t.Errorf("%q: %q, want %q", c.body[:30], got, c.want)
		}
	}
}
