package inject

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"
)

func TestFromRequestJSON(t *testing.T) {
	u, _ := url.Parse("https://app.example/api/search?page=2")
	body := `{"query":{"text":"shoes","limit":10},"tags":["red","blue"],"active":true,"price":19.99,"note":null}`
	pts := FromRequest("post", u, "application/json; charset=utf-8", body,
		map[string]string{"Accept": "application/json", "X-CSRF-Token": "abc", "Cookie": "s=1", "Sec-Fetch-Mode": "cors"}, "test")
	var names []string
	for _, p := range pts {
		names = append(names, string(p.Location)+":"+p.Name)
	}
	want := "query:page body-json:price body-json:query.limit body-json:query.text body-json:tags[0] body-json:tags[1]"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("points:\n got %s\nwant %s", got, want)
	}

	// Replace a nested field; numbers elsewhere keep their text.
	p := pts[3] // query.text
	req, err := p.Build(context.Background(), `x' OR '1'='1<b>`, Replace)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if !strings.Contains(string(b), `"text":"x' OR '1'='1<b>"`) || !strings.Contains(string(b), `"price":19.99`) ||
		!strings.Contains(string(b), `"limit":10`) || !json.Valid(b) {
		t.Errorf("body %s", b)
	}
	if req.Method != "POST" || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("X-Csrf-Token") != "abc" ||
		req.Header.Get("Cookie") != "" || req.Header.Get("Sec-Fetch-Mode") != "" || req.URL.RawQuery != "page=2" {
		t.Errorf("request %s %s %v", req.Method, req.URL, req.Header)
	}

	// A number field, appended to.
	req, _ = pts[2].Build(context.Background(), "'", Append) // query.limit
	b, _ = io.ReadAll(req.Body)
	if !strings.Contains(string(b), `"limit":"10'"`) {
		t.Errorf("append: %s", b)
	}

	// The query point sends the JSON body unchanged.
	req, _ = pts[0].Build(context.Background(), "3'", Replace)
	b, _ = io.ReadAll(req.Body)
	if req.URL.Query().Get("page") != "3'" || string(b) != body {
		t.Errorf("query point: %s %s", req.URL, b)
	}
}

func TestFromRequestForm(t *testing.T) {
	u, _ := url.Parse("https://app.example/api/login")
	pts := FromRequest("POST", u, "application/x-www-form-urlencoded", "user=alice&remember=1", nil, "test")
	if len(pts) != 2 || pts[1].Name != "user" || pts[1].Location != LocForm {
		t.Fatalf("%+v", pts)
	}
	req, _ := pts[1].Build(context.Background(), "bob", Replace)
	b, _ := io.ReadAll(req.Body)
	if string(b) != "remember=1&user=bob" {
		t.Errorf("%s", b)
	}
}

func TestFromRequestOther(t *testing.T) {
	u, _ := url.Parse("https://app.example/api/upload")
	if pts := FromRequest("POST", u, "text/plain", "hello", nil, "test"); len(pts) != 0 {
		t.Errorf("%+v", pts)
	}
	if pts := FromRequest("POST", u, "application/json", "not json", nil, "test"); len(pts) != 0 {
		t.Errorf("%+v", pts)
	}
}
