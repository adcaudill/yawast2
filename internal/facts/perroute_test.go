package facts

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/inject"
)

// TestPerRoute: ten books' pages and chapters (a wiki's records) are a few
// points a route; the site's own pages, under one section, all stay.
func TestPerRoute(t *testing.T) {
	pt := func(method, path, name string, loc inject.Location) inject.Point {
		u, _ := url.Parse("http://wiki.test" + path)
		return inject.Point{Method: method, URL: u, Name: name, Location: loc}
	}
	var pts []inject.Point
	for i := range 10 {
		pts = append(pts, pt("GET", fmt.Sprintf("/books/book-%d", i), "term", inject.LocQuery),
			pt("POST", fmt.Sprintf("/books/book-%d/chapter/ch-%d", i, i), "tags[0][name]", inject.LocForm))
	}
	for _, s := range []string{"users", "audit", "features", "roles", "webhooks", "maintenance"} {
		pts = append(pts, pt("POST", "/settings/"+s, "name", inject.LocForm), pt("POST", "/settings/"+s, s+"_option", inject.LocForm))
	}
	pts = append(pts, pt("GET", "/search", "term", inject.LocQuery))
	count := map[string]int{}
	for _, p := range perRoute(pts) {
		switch {
		case p.URL.Path == "/search":
			count["search"]++
		case p.Name == "term":
			count["book"]++
		case p.Name == "tags[0][name]":
			count["chapter"]++
		default:
			count["settings"]++
		}
	}
	if count["book"] != perRouteKept || count["chapter"] != perRouteKept || count["search"] != 1 || count["settings"] != 12 {
		t.Errorf("kept %v", count)
	}
}
