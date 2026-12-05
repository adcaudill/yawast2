package inject

import (
	"context"
	"net/url"
	"testing"
)

func TestPathPoint(t *testing.T) {
	u, _ := url.Parse("https://example.com/shop/item/42/reviews?page=2")
	p := Point{Method: "GET", URL: u, Location: LocPath, Name: "path[shop/item/{}]", Value: "42", Segment: 3}
	req, err := p.Build(context.Background(), "'/x y", Append)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.URL.String(); got != "https://example.com/shop/item/42%27%2Fx%20y/reviews?page=2" {
		t.Errorf("URL = %s", got)
	}
	other, _ := url.Parse("https://example.com/shop/item/7/reviews")
	q := p
	q.URL = other
	if p.Key() != q.Key() {
		t.Errorf("keys differ: %s, %s", p.Key(), q.Key())
	}
	p.Segment = 9
	if _, err := p.Build(context.Background(), "x", Replace); err == nil {
		t.Error("no error for a missing segment")
	}
}
