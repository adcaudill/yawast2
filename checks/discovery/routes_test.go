package discovery

import (
	"fmt"
	"testing"
)

func TestRoutes(t *testing.T) {
	t.Parallel()
	// Minified Angular (Juice Shop), React Router, Vue Router, and a script
	// with one stray path: (not a table).
	angular := []byte("const r=[{path:`administration`,component:A},{path:`about`,component:B},{path:`track-result`,component:C}," +
		"{path:`address/edit/:addressId`,component:D},{path:`/engine.io`}];" +
		"this.router.navigate([`/track-result`],{queryParams:{id:t}});ngOnInit(){let q=this.route.snapshot.queryParams.q}")
	react := []byte(`<Route path="/dashboard" element={x}/><Route path="/settings/profile"/><Route path="/users/:id"/><Route path="/help"/>`)
	vue := []byte(`routes:[{path:'/home',component:H},{path:'/cart',component:C},{path:'/orders/:orderId',component:O},{path:'/faq'}];new URLSearchParams(location.search).get('ref')`)
	stray := []byte(`cookie({path:"/"}); fetch({path:"/api/x"})`)

	if got := fmt.Sprint(routeTable([][]byte{angular})); got != "[about address/edit/1 administration track-result]" {
		t.Errorf("angular: %s", got)
	}
	if got := fmt.Sprint(routeTable([][]byte{react})); got != "[dashboard help settings/profile users/1]" {
		t.Errorf("react: %s", got)
	}
	if got := fmt.Sprint(routeTable([][]byte{vue})); got != "[cart faq home orders/1]" {
		t.Errorf("vue: %s", got)
	}
	if got := routeTable([][]byte{stray}); len(got) != 0 {
		t.Errorf("stray: %v", got)
	}
	pairs, names := clientParams([][]byte{angular, vue})
	if fmt.Sprint(pairs) != "map[track-result:[id]]" || fmt.Sprint(names) != "[id q ref]" {
		t.Errorf("params: %v %v", pairs, names)
	}
	if got := fmt.Sprint(domRoutes(`<a href="#/contact">c</a><a href="#!/about?x=1">a</a><a routerlink="/login">l</a><a href="/x">x</a><a href="#top">t</a>`)); got != "[/contact !/about /login]" {
		t.Errorf("dom: %s", got)
	}
	// WebGoat's lesson menu: routes without a leading slash.
	if got := fmt.Sprint(domRoutes(`<a href="#lesson/SqlInjection.lesson">s</a><a href="/WebGoat/start.mvc?lang=de#lesson/WebGoatIntroduction.lesson">de</a><a href="#reportCard">r</a>`)); got != "[lesson/SqlInjection.lesson lesson/WebGoatIntroduction.lesson]" {
		t.Errorf("webgoat: %s", got)
	}
}
