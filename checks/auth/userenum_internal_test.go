package auth

import (
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestClassifyDecoys: a settings form with Gitea's autofill decoys (a
// username and a password no one fills in) isn't a sign-in form; a real
// sign-in form is.
func TestClassifyDecoys(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://example.test/alice/project/settings")
	settings := facts.Form{Page: page, Form: htmlx.Form{Method: "POST", Action: page, Fields: []htmlx.Field{
		{Name: "_autofill_dummy_username", Type: "text"}, {Name: "_autofill_dummy_password", Type: "password"},
		{Name: "repo_name", Type: "text", Value: "project"}, {Name: "description", Type: "textarea"},
	}}}
	if _, ok := classify(settings); ok {
		t.Error("a settings form with decoys taken for a sign-in form")
	}
	login, _ := url.Parse("http://example.test/user/login")
	signIn := facts.Form{Page: login, Form: htmlx.Form{Method: "POST", Action: login, Fields: []htmlx.Field{
		{Name: "user_name", Type: "text"}, {Name: "password", Type: "password"},
	}}}
	if tg, ok := classify(signIn); !ok || tg.kind != "login" {
		t.Errorf("the sign-in form: %+v %v", tg, ok)
	}
}
