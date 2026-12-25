package inject

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
)

func TestNamePoints(t *testing.T) {
	u, _ := url.Parse("https://example.com/sort?dir=asc&price=1")
	p := Point{Method: "POST", URL: u, Location: LocFormName, Name: "price", Value: "price", Body: url.Values{"price": {"asc"}, "q": {"x"}}}
	req, err := p.Build(context.Background(), "' or 1", Append)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(req.Body); string(b) != "price%27+or+1=asc&q=x" || req.URL.RawQuery != u.RawQuery {
		t.Errorf("form name: %s ? %s", b, req.URL.RawQuery)
	}
	p.Location = LocQueryName
	if req, err = p.Build(context.Background(), "x", Replace); err != nil || req.URL.RawQuery != "dir=asc&x=1" {
		t.Errorf("query name: %v %v", req.URL, err)
	}
	if req, err = p.Baseline(context.Background()); err != nil || req.URL.RawQuery != u.RawQuery {
		t.Errorf("baseline: %v %v", req.URL, err)
	}
	if p.Body.Get("price") != "asc" {
		t.Error("the point's own body changed")
	}
}

func TestEscapedCookie(t *testing.T) {
	u, _ := url.Parse("https://example.com/")
	p := Point{Method: http.MethodGet, URL: u, Location: LocCookie, Name: "c", Value: "a b", Escaped: true}
	req, err := p.Build(context.Background(), "';\n+", Append)
	if err != nil || req.Header.Get("Cookie") != "c=a%20b%27%3B%0A%2B" {
		t.Errorf("%v %v", req, err)
	}
	p.Escaped = false
	if _, err = p.Build(context.Background(), "\n", Append); err == nil {
		t.Error("a line break sent as it is")
	}
}

func TestScriptHeaders(t *testing.T) {
	u, _ := url.Parse("https://example.com/api")
	h := map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "cors", "X-CSRF-Token": "a", "Authorization": "b", "X-Tenant": "acme", "Region": "north",
		"Content-Type": "application/json", "User-Agent": "x"}
	pts := ScriptHeaders(Request("POST", u, "application/json", `{"a":"b"}`, h, "test"), h)
	if len(pts) != 2 || pts[0].Name != "Region" || pts[1].Name != "X-Tenant" {
		t.Fatalf("points: %+v", pts)
	}
	req, err := pts[0].Build(context.Background(), "z", Replace)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if string(b) != `{"a":"b"}` || req.Header.Get("Region") != "z" || req.Header.Get("X-Tenant") != "acme" || req.Header.Get("X-Csrf-Token") != "a" {
		t.Errorf("request: %s %v", b, req.Header)
	}
}
