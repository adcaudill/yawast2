package auth_test

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestPasswordChangeMissingAndEmail: a signed-in scan with no password
// change form, and a profile form holding the account's email without a
// password field, reports both; one with a change form, and an email form
// asking for the password, neither; a scan not signed in, neither.
func TestPasswordChangeMissingAndEmail(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	profile := form(srv.URL, "/account/profile", "/account/profile", []htmlx.Field{{Name: "name", Type: "text", Value: "Alice"},
		{Name: "email", Type: "email", Value: "alice@example.com"}})
	profileWithPassword := form(srv.URL, "/account/email", "/account/email", []htmlx.Field{
		{Name: "email", Type: "email", Value: "alice@example.com"}, {Name: "current_password", Type: "password"}})
	change := form(srv.URL, "/account/password", "/account/password", []htmlx.Field{
		{Name: "current_password", Type: "password"}, {Name: "new_password", Type: "password"}, {Name: "confirm_password", Type: "password"}})
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("alice@example.com", "pw", ""))}
	for _, c := range []struct {
		name     string
		forms    []facts.Form
		signedIn bool
		want     string
	}{
		{"neither there", []facts.Form{profile}, true, "auth.email-change.no-reauth auth.password-change.missing"},
		{"both there", []facts.Form{profileWithPassword, change}, true, ""},
		{"not signed in", []facts.Form{profile}, false, ""},
	} {
		seed := enginetest.Seed{Forms: c.forms}
		if c.signedIn {
			seed.Session = &facts.SessionInfo{}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, settings, seed, auth.PasswordChange{})
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
