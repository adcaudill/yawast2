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

// TestDuplicatePointKeepsValue: an input seen twice, empty (a link's
// target=) and with a value (a product's known target=db_sql.php), is kept
// once, with the value; a later empty one doesn't replace it.
func TestDuplicatePointKeepsValue(t *testing.T) {
	u1, _ := url.Parse("http://pma.test/index.php?db=&target=&lang=en")
	u2, _ := url.Parse("http://pma.test/index.php?target=db_sql.php")
	pts := []inject.Point{
		{Method: "GET", URL: u1, Name: "target", Value: "", Location: inject.LocQuery},
		{Method: "GET", URL: u2, Name: "target", Value: "db_sql.php", Location: inject.LocQuery},
		{Method: "GET", URL: u1, Name: "target", Value: "", Location: inject.LocQuery},
	}
	env := &engine.Env{Target: u1, KB: engine.NewKB()}
	engine.Append(env.KB, Points, pts...)
	got := InjectionPoints(env)
	if len(got) != 1 || got[0].Value != "db_sql.php" {
		t.Errorf("points %+v", got)
	}
}
