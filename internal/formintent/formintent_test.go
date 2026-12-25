package formintent

import (
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestClassify: forms of the apps the register lab scanned.
func TestClassify(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/")
	for _, tt := range []struct {
		name, html string
		want       Intent
	}{
		{"a sign-in", `<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>`, SignIn},
		{"a sign-in remembering the name", `<form method="post" action="/login"><input name="username" value="ann"><input type="password" name="password"></form>`, SignIn},
		{"a sign-up", `<form method="post" action="/register"><input name="email"><input type="password" name="password"><input type="password" name="password2"></form>`, SignUp},
		{"a reset request", `<form method="post" action="/account/lost_password"><input name="mail"></form>`, Reset},
		{"a search", `<form method="get" action="/search"><input name="q"></form>`, Search},
		{"a search posted", `<form method="post" action="/labels/search"><input name="q"></form>`, Search},
		{"OpenProject's settings, PATCH", `<form method="post" action="/my/settings"><input type="hidden" name="_method" value="patch">` +
			`<select name="user[language]"><option value="en" selected>English</option></select></form>`, Edit},
		{"an edit page with nothing filled in", `<form method="post" action="/en/invoice/edit/1"><input type="date" name="paymentDate"><textarea name="comment"></textarea></form>`, Edit},
		{"a profile filled in", `<form method="post" action="/profile"><input name="name" value="Ann"></form>`, Edit},
		{"Redmine's news, to its list", `<form method="post" action="/projects/handbook/news"><input name="news[title]"><textarea name="news[description]"></textarea></form>`, Create},
		{"WordPress's comment", `<form method="post" action="/wp-comments-post.php"><textarea name="comment"></textarea><input name="author"><input name="email"></form>`, Create},
		{"Django admin's add user", `<form method="post" action="/admin/auth/user/add/"><input name="username"><input type="password" name="password1"><input type="password" name="password2"></form>`, Create},
		{"a password change", `<form method="post" action="/my/password"><input type="password" name="password"><input type="password" name="new_password"><input type="password" name="new_password_confirmation"></form>`, Other},
	} {
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if got := Classify(nil, forms[0]); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
