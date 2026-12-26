package facts

import (
	"maps"
	"net/url"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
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

// TestCapturedEditForm: the inputs of an edit form as a browser sent it are
// put back too, and the choices its page's form leaves out stay out
// (BookStack's language, left as a payload); another form's are kept.
func TestCapturedEditForm(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/my-account/profile")
	env := &engine.Env{Target: page, KB: engine.NewKB()}
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/my-account/profile"><input type="hidden" name="_method" value="put">
		<input name="name" value="Ann"><select name="language"><option selected>en</option></select>
		<input name="town"><input name="tenant"></form>`))
	engine.Append(env.KB, Points, inject.FromForm(forms[0], "form@"+page.String())...)
	sent := func(body string) []inject.Point {
		return inject.FromRequest("POST", page, "application/x-www-form-urlencoded", body, nil, "api@"+page.String())
	}
	engine.Append(env.KB, Points, sent("_method=put&name=Ann&language=en&reset=false&town=")...)
	engine.Append(env.KB, Points, sent("_method=delete&name=Ann&language=en&why=x&town=")...) // another form
	withQuery, _ := url.Parse(page.String() + "?return_url=/")
	engine.Append(env.KB, Points, inject.FromRequest("POST", withQuery, "application/x-www-form-urlencoded", "_method=put&name=Ann&language=en&town=", nil, "api@"+page.String())...)
	engine.Append(env.KB, Points, sent("comment=hi")...)
	got := map[string]bool{}
	for _, p := range InjectionPoints(env) {
		got[p.Name] = p.Restore != nil
	}
	if want := map[string]bool{"name": true, "reset": true, "comment": false, "town": true, "tenant": true, "why": false, "return_url": true}; !maps.Equal(got, want) {
		t.Errorf("tested, and put back: %v, want %v", got, want)
	}
}

// TestCapturedChoices: an edit form with only lists has no input to test,
// but the request a browser sent for it is still an edit, put back
// (NetBox's preferences, left in Czech).
func TestCapturedChoices(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/user/preferences/")
	env := &engine.Env{Target: page, KB: engine.NewKB()}
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/user/preferences/"><select name="language"><option value="" selected>Auto</option><option value="cs">Czech</option></select>
		<select name="per_page"><option>25</option></select></form>`))
	engine.Append(env.KB, Forms, Form{Page: page, Form: forms[0]})
	engine.Append(env.KB, Points, inject.FromForm(forms[0], "form@"+page.String())...)
	hdr := inject.FromRequest("POST", page, "application/x-www-form-urlencoded", "language=cs&per_page=25", nil, "api@"+page.String())
	q := hdr[0]
	q.Name, q.Location = "Hx-Request", inject.LocHeader
	engine.Append(env.KB, Points, append(hdr, q)...)
	pts := InjectionPoints(env)
	if len(pts) != 1 || pts[0].Name != "Hx-Request" || pts[0].Restore.Encode() != "language=&per_page=25" {
		t.Errorf("%+v", pts)
	}
}
