package web

import (
	"fmt"
	"net/http"
	"slices"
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
