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

// TestPerRoutePages: pages of one section that share an input each run
// their own code, and all stay; records' names are a few a route.
func TestPerRoutePages(t *testing.T) {
	points := func(format string, names ...string) []inject.Point {
		var pts []inject.Point
		for _, n := range names {
			u, _ := url.Parse("http://site.test" + fmt.Sprintf(format, n))
			pts = append(pts, inject.Point{Method: "GET", URL: u, Name: "q", Location: inject.LocQuery})
		}
		return pts
	}
	var slugs, own []string
	for i := range 25 {
		slugs = append(slugs, fmt.Sprintf("my-%c-trip", 'a'+i))
		own = append(own, fmt.Sprintf("ywabcde%c", 'a'+i))
	}
	for name, c := range map[string]struct {
		pts  []inject.Point
		want int
	}{
		"an API's resources":     {points("/api/%s", "users", "orders", "invoices", "products", "carts", "tags", "files"), 7},
		"a section's subpages":   {points("/db/%s/error", "int", "str", "like", "paren", "func", "order", "limit"), 7},
		"scripts with a number":  {points("/app/%s", "step1.php", "step2.php", "step3.php", "step4.php", "step5.php"), 5},
		"API versions":           {points("/api/%s/users", "v1", "v2", "v3", "v4", "v5"), 5},
		"a few hyphenated pages": {points("/reports/%s", "sales-summary", "tax-summary", "stock-levels", "late-orders", "top-buyers", "ad-spend"), 6},
		"IDs":                    {points("/orders/%s", "1", "2", "3", "4", "5", "6"), perRouteKept},
		"a blog's posts":         {points("/posts/%s", slugs...), perRouteKept},
		"the scan's own records": {points("/books/%s", own...), perRouteKept},
	} {
		if got := len(perRoute(c.pts)); got != c.want {
			t.Errorf("%s: kept %d of %d, want %d", name, got, len(c.pts), c.want)
		}
	}
}
