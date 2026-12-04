package inject_test

import (
	"context"
	"io"
	"net/url"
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
	if len(pts) != 2 || pts[0].Name != "q" || pts[1].Name != "csrf" {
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
	if string(body) != "all=1&csrf=t&go=Go&q=PAYLOAD" {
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
