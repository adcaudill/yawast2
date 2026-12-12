package facts

import (
	"net/url"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestOwnSignInNameNotInjected: a form that saves the scan's own sign-in
// name isn't injected into there (its other fields are); a search for it
// is, and --destructive injects everywhere.
func TestOwnSignInNameNotInjected(t *testing.T) {
	u, _ := url.Parse("http://shop.test/customer/info")
	q, _ := url.Parse("http://shop.test/search")
	pts := []inject.Point{
		{Method: "POST", URL: u, Name: "Email", Value: "Scan@Example.com", Location: inject.LocForm},
		{Method: "POST", URL: u, Name: "FirstName", Value: "Scan", Location: inject.LocForm},
		{Method: "GET", URL: q, Name: "q", Value: "scan@example.com", Location: inject.LocQuery},
	}
	for _, destructive := range []bool{false, true} {
		env := &engine.Env{Target: u, KB: engine.NewKB(), Settings: engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("scan@example.com", "", "")), Destructive: destructive}}
		engine.Append(env.KB, Points, pts...)
		var names []string
		for _, p := range InjectionPoints(env) {
			names = append(names, p.Name)
		}
		want := 2
		if destructive {
			want = 3
		}
		if len(names) != want {
			t.Errorf("destructive %v: points %v", destructive, names)
		}
	}
}
