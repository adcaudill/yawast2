package inject

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestSafeSubmit: a form sent with its safe button, when another button
// alone makes it look destructive.
func TestSafeSubmit(t *testing.T) {
	action, _ := url.Parse("https://example.com/guestbook")
	f := htmlx.Form{Method: "POST", Action: action, Labels: []string{"Sign Guestbook", "Clear Guestbook"}, Fields: []htmlx.Field{
		{Name: "message", Type: "textarea"},
		{Name: "btnSign", Type: "submit", Value: "Sign Guestbook"},
		{Name: "btnClear", Type: "submit", Value: "Clear Guestbook"},
	}}
	pts := FromForm(f, "form@https://example.com/guestbook")
	if len(pts) != 1 || pts[0].Body.Get("btnSign") == "" || pts[0].Body.Has("btnClear") || pts[0].Hazard().Found() {
		t.Fatalf("points: %+v", pts)
	}
	// A hidden action that deletes holds the form whichever button.
	f.Fields = append(f.Fields, htmlx.Field{Name: "action", Type: "hidden", Value: "delete"})
	if pts := FromForm(f, "x"); len(pts) == 0 || !pts[0].Hazard().Found() {
		t.Errorf("a deleting form came out safe: %+v", pts)
	}
}

// TestFromFormFills: a form's empty visible fields are filled as a person
// would (a text field named age with a number, an email with an address),
// so a field is tested with the rest valid (Struts' showcase, S2-048);
// hidden fields and filled ones keep their values.
func TestFromFormFills(t *testing.T) {
	action, _ := url.Parse("https://example.com/save")
	f := htmlx.Form{Method: "POST", Action: action, Fields: []htmlx.Field{
		{Name: "name", Type: "text"},
		{Name: "age", Type: "text"},
		{Name: "contact_email", Type: "text"},
		{Name: "description", Type: "textarea"},
		{Name: "token", Type: "hidden"},
		{Name: "city", Type: "text", Value: "Lyon"},
	}}
	pts := FromForm(f, "x")
	if len(pts) == 0 {
		t.Fatal("no points")
	}
	b := pts[0].Body
	for k, want := range map[string]string{"name": "yawast", "age": "1", "contact_email": "yawast@example.com",
		"description": "yawast", "token": "", "city": "Lyon"} {
		if got := b.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

// A form is filled with values its own page says it takes, and an empty
// choice that a form needs is made; an edit form's choices, and a search's,
// stay as they are.
func TestFromFormFitsRules(t *testing.T) {
	page := mustParse(t, "http://t.test/")
	html := `<form action="/bookings" method="METHOD">
<input name="age" type="number" min="18" max="99"><input name="code" pattern="[A-Z]{3}-\d{4}">
<input name="nick" minlength="10"><input name="day" type="date" min="2030-05-01">
<select name="room"><option value="">Choose one</option><option value="old" disabled>Old</option><option value="7">Seven</option></select>
<input type="checkbox" name="terms" required><input type="checkbox" name="news">
<button>Book now</button></form>`
	body := func(method string) url.Values {
		_, forms := htmlx.Parse(page, []byte(strings.Replace(html, "METHOD", method, 1)))
		pts := FromForm(forms[0], "form@http://t.test/")
		if len(pts) == 0 {
			t.Fatal("no points")
		}
		if method == "GET" {
			return pts[0].URL.Query()
		}
		return pts[0].Body
	}
	v := body("POST")
	for name, want := range map[string]string{"age": "18", "nick": "yawastaaaa", "day": "2030-05-01", "room": "7", "terms": "on", "news": ""} {
		if v.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, v.Get(name), want)
		}
	}
	if !regexp.MustCompile(`^[A-Z]{3}-\d{4}$`).MatchString(v.Get("code")) {
		t.Errorf("code = %q", v.Get("code"))
	}
	if g := body("GET"); g.Get("room") != "" || g.Get("terms") != "on" {
		t.Errorf("search form: %v", g)
	}
}

// TestSafeSubmitPlainButton: Gitea's comment form, whose named button
// closes the issue, is sent as its other one, without a name, sends it. A
// form with only the named one is held.
func TestSafeSubmitPlainButton(t *testing.T) {
	page, _ := url.Parse("https://example.com/owner/repo/issues/1")
	const start = `<form class="ui form" action="/owner/repo/issues/1/comments" method="post"><textarea name="content"></textarea>` +
		`<button name="status" value="close">Close Issue</button>`
	for body, held := range map[string]bool{start + `<button class="primary">Comment</button></form>`: false, start + `</form>`: true,
		start + `<button>Delete all</button></form>`: true} {
		_, forms := htmlx.Parse(page, []byte(body))
		pts := FromForm(forms[0], "form@"+page.String())
		if len(pts) != 1 || pts[0].Hazard().Found() != held || (!held && pts[0].Body.Has("status")) {
			t.Errorf("held, want %v: %+v", held, pts)
		}
	}
}

// TestSameSiteHeaders: a form is sent with the page it's on as a browser
// would name it; a captured header, and a payload in it, are kept.
func TestSameSiteHeaders(t *testing.T) {
	u, _ := url.Parse("https://shop.example.com/save?id=1")
	at := func(p Point, payload string) http.Header {
		t.Helper()
		req, err := p.Build(context.Background(), payload, Replace)
		if err != nil {
			t.Fatal(err)
		}
		return req.Header
	}
	form := Point{Method: "POST", URL: u, Location: LocForm, Name: "a", Body: url.Values{"a": {"1"}}, Source: "form@https://shop.example.com/edit?id=1#top"}
	if h := at(form, "x"); h.Get("Referer") != "https://shop.example.com/edit?id=1" || h.Get("Origin") != "https://shop.example.com" {
		t.Errorf("form: %v", h)
	}
	form.Source = "form@https://other.example.com/"
	if h := at(form, "x"); h.Get("Referer") != "https://shop.example.com/save?id=1" {
		t.Errorf("found elsewhere: %v", h)
	}
	form.Header = http.Header{"Origin": {"https://app.example.com"}}
	if h := at(form, "x"); h.Get("Origin") != "https://app.example.com" {
		t.Errorf("captured: %v", h)
	}
	if h := at(Point{Method: "POST", URL: u, Location: LocHeader, Name: "Referer"}, "payload"); h.Get("Referer") != "payload" {
		t.Errorf("payload: %v", h)
	}
	if h := at(Point{Method: "GET", URL: u, Location: LocQuery, Name: "id"}, "x"); h.Get("Referer")+h.Get("Origin") != "" {
		t.Errorf("GET: %v", h)
	}
}

// TestPlaceholderChoice: a list left on an option that says nothing gets
// the first real one, whatever the blank's value; one with a choice made
// keeps it, and so does a form that edits a record.
func TestPlaceholderChoice(t *testing.T) {
	base, _ := url.Parse("https://example.com/new")
	page := func(action string) string {
		return `<form method="post" action="` + action + `"><input name="name">
<select name="client"><option value="-1">&nbsp;</option><option value="2">Prospect</option></select>
<select name="country"><option value="0">-- Select a country --</option><optgroup><option value="30">Peru</option></optgroup></select>
<select name="status"><option value="0">Closed</option><option value="1" selected>Open</option></select>
<select name="kind"><option value="0">Selectable stock</option><option value="1">Other</option></select><input type="submit" value="Create"></form>`
	}
	_, forms := htmlx.Parse(base, []byte(page("/add")))
	b := FromForm(forms[0], "x")[0].Body
	if b.Get("client") != "2" || b.Get("country") != "30" || b.Get("status") != "1" || b.Get("kind") != "0" {
		t.Errorf("body: %v", b)
	}
	if v := AsShown(forms[0], true); v.Get("client") != "-1" {
		t.Errorf("an edit form's choice changed: %v", v)
	}
}

// TestGeneratedCode: a code the page numbers the record with is another in
// each request; other prefilled values, hidden ones, and a code under test
// are sent as they are.
func TestGeneratedCode(t *testing.T) {
	base, _ := url.Parse("https://example.com/new")
	_, forms := htmlx.Parse(base, []byte(`<form method="post" action="/add"><input name="name"><input name="code" value="CU2612-0003">
<input name="qty" value="100"><input name="on" value="2026-01-15"><input type="hidden" name="ref" value="CU2612-0001"><input type="submit" value="Create"></form>`))
	codes := map[string]bool{}
	for _, p := range FromForm(forms[0], "x") {
		for range 5 {
			req, err := p.Build(context.Background(), "'", Append)
			if err != nil {
				t.Fatal(err)
			}
			_ = req.ParseForm()
			code := req.PostForm.Get("code")
			switch p.Name {
			case "code":
				if code != "CU2612-0003'" {
					t.Errorf("under test: %s", code)
				}
			case "name":
				codes[code] = true
				if !strings.HasPrefix(code, "CU2612-") || len(code) != 11 || req.PostForm.Get("qty") != "100" ||
					req.PostForm.Get("on") != "2026-01-15" || req.PostForm.Get("ref") != "CU2612-0001" {
					t.Errorf("sent: %v", req.PostForm)
				}
			}
		}
	}
	if len(codes) < 3 {
		t.Errorf("codes: %v", codes)
	}
}

// TestUniqueFields: a form that creates a record gets another login and
// address each time; one that signs in, the same.
func TestUniqueFields(t *testing.T) {
	base, _ := url.Parse("https://example.com/users")
	send := func(form string) url.Values {
		t.Helper()
		_, forms := htmlx.Parse(base, []byte(form))
		for _, p := range FromForm(forms[0], "x") {
			if p.Name == "note" {
				req, err := p.Build(context.Background(), "x", Replace)
				if err != nil {
					t.Fatal(err)
				}
				_ = req.ParseForm()
				return req.PostForm
			}
		}
		t.Fatal("no note")
		return nil
	}
	create := `<form method="post" action="/users/create"><input type="hidden" name="action" value="add"><input type="text" name="login">
<input type="email" name="email"><input type="text" name="api_key"><input type="text" name="note"><input type="submit" value="Create user"></form>`
	a, b := send(create), send(create)
	if a.Get("api_key") == b.Get("api_key") || a.Get("login") == b.Get("login") && a.Get("email") == b.Get("email") || !strings.HasPrefix(a.Get("login"), "yawast") ||
		!strings.HasSuffix(a.Get("email"), "@example.com") {
		t.Errorf("created with %v, then %v", a, b)
	}
	signIn := `<form method="post" action="/login"><input type="text" name="login"><input type="password" name="password"><input type="text" name="note">
<input type="submit" value="Sign in"></form>`
	if a, b := send(signIn), send(signIn); a.Get("login") != b.Get("login") {
		t.Errorf("signed in with %v, then %v", a, b)
	}
}

// TestCancelButton: a form isn't sent with its Cancel button where it has
// another, named or not.
func TestCancelButton(t *testing.T) {
	base, _ := url.Parse("https://example.com/price")
	for buttons, want := range map[string]string{
		`<input type="submit" value="Save"><input type="submit" name="cancel" value="Cancel">`:             "qty=1",
		`<input type="submit" name="cancel" value="Cancel"><input type="submit" name="save" value="Save">`: "qty=1&save=Save",
		`<input type="submit" name="cancel" value="Cancel">`:                                               "cancel=Cancel&qty=1",
	} {
		_, forms := htmlx.Parse(base, []byte(`<form method="post" action="/price"><input name="qty" value="1">`+buttons+`</form>`))
		pts := FromForm(forms[0], "x")
		if len(pts) != 1 || pts[0].Body.Encode() != want {
			t.Errorf("%s\nsent %v, not %s", buttons, pts, want)
		}
	}
}

func TestUniqueFieldNames(t *testing.T) {
	for name, want := range map[string]bool{"login": true, "member_login": true, "user[email]": true, "username": true, "ref": true, "product[sku]": true,
		"api_key": true, "zip_code": false, "country_code": false, "barcode": false, "last_login_date": false, "note": false} {
		if uniqueField.MatchString(name) != want {
			t.Errorf("%s: not %v", name, want)
		}
	}
}

func TestManyUniqueFields(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range []string{"yawast", "yawast@example.com"} {
		for range 1000 {
			seen[anotherCode(v)] = true
		}
	}
	if len(seen) < 1995 {
		t.Errorf("%d different of 2000", len(seen))
	}
}

// TestPutsBackRecord: Dolibarr's note form, whose address doesn't say it
// edits: the note is put back as empty as it was, and a list's choice is
// still tested.
func TestPutsBackRecord(t *testing.T) {
	page := mustParse(t, "http://lab.test/projet/note.php?id=1")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/projet/note.php"><input type="hidden" name="action" value="setnote_private">
		<input type="hidden" name="id" value="1"><textarea name="note_private"></textarea><select name="kind"><option value="a">A</option></select></form>`))
	tested := map[string]bool{}
	for _, p := range FromForm(forms[0], "form@"+page.String()) {
		tested[p.Name] = true
		if p.Restore == nil || !p.Restore.Has("note_private") || p.Restore.Get("note_private") != "" || p.Body.Get("note_private") == "" {
			t.Errorf("%s: put back as %v, sent as %v", p.Name, p.Restore, p.Body)
		}
	}
	if !tested["note_private"] || !tested["kind"] {
		t.Errorf("tested %v", tested)
	}
}

// TestPutBackAccepted: a site that refuses a form without its page's
// Referer, saying so with a 200 (Dolibarr): the put-back is taken as the
// edit was, a header's test puts back the form it sends too, and one that's
// refused is known not to have been put back.
func TestPutBackAccepted(t *testing.T) {
	var note string
	refuse, keeps := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "" || (refuse && r.FormValue("note") == "") {
			fmt.Fprint(w, "Access refused by CSRF protection in main.inc.php.")
			return
		}
		if v := r.FormValue("note"); v != "" || !keeps {
			note = v
		}
		fmt.Fprint(w, "saved: "+note)
	}))
	defer srv.Close()
	page := mustParse(t, srv.URL+"/note.php?id=1")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/note.php"><input type="hidden" name="action" value="setnote">
		<input type="hidden" name="id" value="1"><textarea name="note"></textarea></form>`))
	p := FromForm(forms[0], "form@"+page.String())[2]
	header := p
	header.Location, header.Name, header.Value = LocHeader, "X-Forwarded-For", ""
	c, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatal(err)
	}
	send := func(p Point) {
		req, err := p.Build(context.Background(), "ywpayload", Replace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []Point{p, header} {
		if send(p); note != "" || len(c.Unrestored()) != 0 {
			t.Errorf("%s: the note is %q, not put back: %v", p.Name, note, c.Unrestored())
		}
	}
	refuse = true
	if send(p); len(c.Unrestored()) != 1 {
		t.Errorf("a refused put-back passed for done: %v", c.Unrestored())
	}
	refuse = false
	if send(p); len(c.Unrestored()) != 0 {
		t.Errorf("put back since: %v", c.Unrestored())
	}
	keeps = true // an empty value is ignored
	if send(p); len(c.Unrestored()) != 1 {
		t.Errorf("a value still shown passed for put back: %v", c.Unrestored())
	}
	note, keeps = "", false
	if send(p); len(c.Unrestored()) != 1 { // another field's, put back since
		t.Errorf("a value kept was forgotten: %v", c.Unrestored())
	}
}

// TestFillForm: a form that edits a record is sent with the record's own
// values, a ticked box without a value as "on"; one that adds is filled in.
func TestFillForm(t *testing.T) {
	page := mustParse(t, "http://lab.test/dcim/device-types/1/edit/")
	for action, want := range map[string]string{
		"/dcim/device-types/1/edit/": "comments=&full=on&model=X1",
		"/dcim/device-types/add/":    "comments=yawast&full=on&model=X1&unused=on",
	} {
		_, forms := htmlx.Parse(page, []byte(`<form method="post" action="`+action+`"><input name="model" value="X1"><input type="checkbox" name="full" checked>
			<input type="checkbox" name="unused"><textarea name="comments"></textarea></form>`))
		if got := FillForm(forms[0]).Encode(); got != want {
			t.Errorf("%s: %s, want %s", action, got, want)
		}
	}
}

// TestMultipleList: an edit form's list that takes several values is sent
// with all that are selected, or not at all (NetBox refuses an empty tags=);
// a new record's gets one.
func TestMultipleList(t *testing.T) {
	page := mustParse(t, "http://lab.test/dcim/sites/1/edit/")
	html := `<form method="post"><input name="name" value="HQ"><select multiple name="tags"><option value="1" selected>a</option><option value="2">b</option>
		<option value="3" selected>c</option></select><select multiple name="asns"></select><select multiple name="roles"><option value="9">x</option></select></form>`
	_, forms := htmlx.Parse(page, []byte(html))
	p := FromForm(forms[0], "form@"+page.String())[0]
	for what, v := range map[string]url.Values{"sent": p.Body, "put back": p.Restore, "as shown": AsShown(forms[0], true)} {
		if v.Encode() != "name=HQ&tags=1&tags=3" {
			t.Errorf("%s: %s", what, v.Encode())
		}
	}
	if v := AsShown(forms[0], false); v.Get("roles") != "9" || v.Has("asns") {
		t.Errorf("a new record: %s", v.Encode())
	}
}

// TestStampedForm: a site that refuses to save a record changed since its
// form was made, showing the form again (NetBox's _init_time): each test is
// taken, and put back.
func TestStampedForm(t *testing.T) {
	name, saved, refused := "HQ", time.Now().Add(-time.Hour), 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, _ := strconv.ParseFloat(r.FormValue("_init_time"), 64)
		if at < float64(saved.UnixMicro())/1e6 {
			refused++
			fmt.Fprint(w, "This object has been modified since the form was rendered.")
			return
		}
		name, saved = r.FormValue("name"), time.Now()
		http.Redirect(w, r, "/sites/1/", http.StatusFound)
	}))
	defer srv.Close()
	page := mustParse(t, srv.URL+"/sites/1/edit/")
	_, forms := htmlx.Parse(page, fmt.Appendf(nil, `<form method="post"><input type="hidden" name="_init_time" value="%d.5"><input name="name" value="HQ"></form>`, time.Now().Unix()-1))
	pts := FromForm(forms[0], "form@"+page.String())
	p := pts[len(pts)-1]
	c, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		req, err := p.Build(context.Background(), "ywpayload", Replace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	if name != "HQ" || refused > 0 || len(c.Unrestored()) > 0 {
		t.Errorf("the name is %q; %d refused; not put back: %v", name, refused, c.Unrestored())
	}
	// Without the time, the put-back is refused, and known to be.
	p.Restore = url.Values{"name": {"HQ"}}
	p.Seen = p.Seen.Add(-time.Minute)
	for i := range 2 {
		if i == 1 {
			p.Seen = time.Now().Add(time.Hour) // refused itself, as is its put-back
		}
		req, _ := p.Build(context.Background(), "ywpayload", Replace)
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
		if len(c.Unrestored()) != 1 {
			t.Errorf("%d: a put-back answered with the form again passed for done", i)
		}
	}
}
