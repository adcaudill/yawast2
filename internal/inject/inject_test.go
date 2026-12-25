package inject_test

import (
	"context"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestBuildQuery(t *testing.T) {
	u := mustURL(t, "http://x.test/item?id=1&sort=asc")
	pts := inject.FromURL(u, "test")
	if len(pts) != 2 || pts[0].Name != "id" || pts[1].Name != "sort" {
		t.Fatalf("points = %+v", pts)
	}
	req, err := pts[0].Build(context.Background(), "'", inject.Append)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.URL.RawQuery; got != "id=1%27&sort=asc" {
		t.Errorf("query = %q", got)
	}
	if !pts[0].Idempotent() {
		t.Error("GET point should be idempotent")
	}
}

func TestFromFormPOST(t *testing.T) {
	base := mustURL(t, "http://x.test/page")
	_, forms := htmlx.Parse(base, []byte(`<form method="post" action="/search">
		<input name="q" value="a"><input type="hidden" name="csrf" value="t">
		<input type="checkbox" name="all" value="1"><input type="file" name="up">
		<input type="submit" name="go" value="Go"></form>`))
	if len(forms) != 1 {
		t.Fatalf("forms = %d", len(forms))
	}
	pts := inject.FromForm(forms[0], "test")
	// The checkbox is tested too, but not sent when unchecked; the
	// anti-forgery token is sent as given, not tested.
	if len(pts) != 2 || pts[0].Name != "q" || pts[1].Name != "all" || pts[0].Body.Has("all") || pts[0].Body.Get("csrf") != "t" {
		t.Fatalf("points = %+v", pts)
	}
	p := pts[0]
	if p.Location != inject.LocForm || p.Idempotent() || p.URL.String() != "http://x.test/search" {
		t.Errorf("point = %+v", p)
	}
	req, err := p.Build(context.Background(), "PAYLOAD", inject.Replace)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	if string(body) != "csrf=t&go=Go&q=PAYLOAD" { // the unchecked checkbox is not sent
		t.Errorf("body = %q", body)
	}
	if req.Method != "POST" || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("method/content-type = %s/%s", req.Method, req.Header.Get("Content-Type"))
	}
}

func TestBuildHeaderAndCookie(t *testing.T) {
	u := mustURL(t, "http://x.test/")
	h := inject.Point{Method: "GET", URL: u, Location: inject.LocHeader, Name: "X-Forwarded-For"}
	req, err := h.Build(context.Background(), "1.2.3.4'", inject.Replace)
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Forwarded-For") != "1.2.3.4'" {
		t.Errorf("header = %q", req.Header.Get("X-Forwarded-For"))
	}

	c := inject.Point{Method: "GET", URL: u, Location: inject.LocCookie, Name: "session", Value: "abc"}
	req, err = c.Build(context.Background(), "x", inject.Append)
	if err != nil {
		t.Fatal(err)
	}
	if ck, err := req.Cookie("session"); err != nil || ck.Value != "abcx" {
		t.Errorf("cookie = %v, %v", ck, err)
	}
}

func TestKeyIgnoresValues(t *testing.T) {
	a := inject.FromURL(mustURL(t, "http://x.test/item?id=1"), "a")[0]
	b := inject.FromURL(mustURL(t, "http://x.test/item?id=2"), "b")[0]
	if a.Key() != b.Key() {
		t.Errorf("keys differ: %q vs %q", a.Key(), b.Key())
	}
}

// TestFromFormAsBrowser: a form is sent as a browser sends it, and every
// field that reaches the server is tested.
func TestFromFormAsBrowser(t *testing.T) {
	base := mustURL(t, "http://x.test/page")
	_, forms := htmlx.Parse(base, []byte(`<form method="post" action="/order">
		<input type="radio" name="size" value="S"><input type="radio" name="size" value="M" checked><input type="radio" name="size" value="L">
		<input type="checkbox" name="gift" value="yes" checked><input type="checkbox" name="wrap" value="yes">
		<select name="sort"><option value="name">Name</option><option value="date" selected>Date</option></select>
		<select name="dir"><optgroup label="x"><option>asc</option><option>desc</option></optgroup></select>
		<textarea name="note">hello</textarea><input type="date" name="from" value="2026-01-01">
		<input type="submit" name="go" value="Order"><input type="submit" name="alt" value="Other"></form>`))
	pts := inject.FromForm(forms[0], "test")
	var names []string
	for _, p := range pts {
		names = append(names, p.Name)
	}
	if got := strings.Join(names, ","); got != "size,gift,wrap,sort,dir,note,from" {
		t.Errorf("points: %s", got)
	}
	if got := pts[0].Body.Encode(); got != "dir=asc&from=2026-01-01&gift=yes&go=Order&note=hello&size=M&sort=date" {
		t.Errorf("body: %s", got)
	}
	req, err := pts[2].Build(context.Background(), "x", inject.Replace) // the unchecked checkbox
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if !strings.Contains(string(b), "wrap=x") {
		t.Errorf("unchecked checkbox not sent when tested: %s", b)
	}
}

// TestKeyScreens: bare words in the query pick a page; values, tokens, and
// the parameter itself don't.
func TestKeyScreens(t *testing.T) {
	key := func(query, name string) string {
		u, _ := url.Parse("https://x.test/controller.php?" + query)
		return inject.Point{Method: "GET", URL: u, Location: inject.LocQuery, Name: name}.Key()
	}
	if key("document&view&patient_id=1", "patient_id") == key("document&list&patient_id=1", "patient_id") {
		t.Error("two screens are one point")
	}
	if key("id=1&action=view", "id") == key("id=1&action=edit", "id") || key("page=users&q=a", "q") == key("page=news&q=a", "q") {
		t.Error("an action's screen isn't told apart")
	}
	if key("action=view", "action") != key("action=edit", "action") {
		t.Error("the action itself is a point for each of its values")
	}
	for _, q := range [][2]string{{"action=edit&id=1&mode=a1", "mode=a1&id=2&action=edit"}, {"page=1&id=1", "page=2&id=1"}, {"document&view&id=1", "document&view&id=2&sort=a"}, {"id=1&q=", "id=1"}, {"id=1&1700000000", "id=1&1700000001"}, {"id", "id=1"}} {
		if key(q[0], "id") != key(q[1], "id") {
			t.Errorf("%s and %s are told apart", q[0], q[1])
		}
	}
}

// TestQueryKeptAsLinked: a test changes one value of the query; the order of
// the rest, and words without a value, stay.
func TestQueryKeptAsLinked(t *testing.T) {
	for query, want := range map[string]string{
		"document&view&patient_id=1&doc_id=2":  "document&view&patient_id=x%26%27&doc_id=2",
		"z=1&patient_id=1&a=%20b&patient_id=2": "z=1&patient_id=x%26%27&a=%20b",
		"patient%5Fid=1&b":                     "patient_id=x%26%27&b",
		"b=1":                                  "b=1&patient_id=x%26%27",
		"":                                     "patient_id=x%26%27",
	} {
		u, _ := url.Parse("https://x.test/controller.php?" + query)
		req, err := inject.Point{Method: "GET", URL: u, Location: inject.LocQuery, Name: "patient_id"}.Build(context.Background(), "x&'", inject.Replace)
		if err != nil {
			t.Fatal(err)
		}
		if req.URL.RawQuery != want {
			t.Errorf("%s: sent %s, not %s", query, req.URL.RawQuery, want)
		}
	}
}
