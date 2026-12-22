package jsapi

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func calls(t *testing.T, scripts ...string) []string {
	t.Helper()
	var in [][]byte
	for _, s := range scripts {
		in = append(in, []byte(s))
	}
	var out []string
	for _, c := range Extract(in) {
		out = append(out, c.Method+" "+c.Path)
	}
	return out
}

func expect(t *testing.T, got []string, want, not []string) {
	t.Helper()
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	for _, n := range not {
		if slices.Contains(got, n) {
			t.Errorf("unexpected %q in %v", n, got)
		}
	}
}

// TestRouteHelpers: Mattermost's Client4 builds every path from route
// helpers, joined with "".concat(), and says each call's method in its
// options. A menu's url property elsewhere isn't the client's base.
func TestRouteHelpers(t *testing.T) {
	t.Parallel()
	src := `class Client4{constructor(){c(this,"url",""),c(this,"urlVersion","/api/v4"),` +
		`c(this,"patchUser",(t=>this.doFetch("".concat(this.getUserRoute(t.id),"/patch"),{method:"put",body:JSON.stringify(t)}))),` +
		`c(this,"getMe",(()=>this.doFetch("".concat(this.getUserRoute("me")),{method:"get"}))),` +
		`c(this,"deleteChannel",(t=>this.doFetch("".concat(this.getChannelRoute(t)),{method:"delete"}))),` +
		`c(this,"getConfig",(()=>this.doFetch("".concat(this.getBaseRoute(),"/config"),{method:"get"}))),` +
		`c(this,"getStats",(t=>this.doFetch("".concat(this.getUsersRoute(),"/stats").concat((0,r.buildQueryString)(t)),{method:"get"})))}` +
		`getBaseRoute(){return"".concat(this.url).concat(this.urlVersion)}` +
		`getUsersRoute(){return"".concat(this.getBaseRoute(),"/users")}` +
		`getUserRoute(t){return"".concat(this.getUsersRoute(),"/").concat(t)}` +
		`getChannelRoute(t){return"".concat(this.getBaseRoute(),"/channels/").concat(t)}}` +
		`const menu=[{url:"/admin_console/users",title:"Users"}];`
	expect(t, calls(t, src),
		[]string{"PUT /api/v4/users/{p}/patch", "GET /api/v4/users/me", "DELETE /api/v4/channels/{p}", "GET /api/v4/config", "GET /api/v4/users/stats"},
		[]string{"GET /admin_console/users/api/v4/config"})
}

// TestServiceSubclasses: an Angular service's base builds its URL from a
// base and the resource name its subclasses pass to super(), and appends
// an id when given; the classes are minified to the same name, t, inside
// their wrappers. Another base class's own base doesn't leak into them.
func TestServiceSubclasses(t *testing.T) {
	t.Parallel()
	src := `const ni={production:!0,apiBaseUrl:document.baseURI+"api/"};` +
		`class Cl{constructor(n,e){this.http=n,this.resourceName=e,this.baseUrl=ni.apiBaseUrl}` +
		`getResourceUrl(n=null,e=null){let i=` + "`${this.baseUrl}${this.resourceName}/`" + `;return n&&(i+=` + "`${n}/`" + `),e&&(i+=` + "`${e}/`" + `),i}` +
		`list(){return this.http.get(this.getResourceUrl())}get(n){return this.http.get(this.getResourceUrl(n))}` +
		`delete(n){return this.http.delete(this.getResourceUrl(n.id))}}` +
		`class Nf extends Cl{constructor(n,e){super(n,e)}}` +
		`let Tags=(()=>{class t extends Nf{constructor(e){super(e,"tags")}}return t})();` +
		`let Docs=(()=>{class t extends Cl{constructor(e){super(e,"documents")}}return t})();` +
		`let Cfg=(()=>{class t{constructor(e){this.http=e,this.baseUrl=ni.apiBaseUrl+"config/"}getConfig(){return this.http.get(this.baseUrl)}}return t})();` +
		`class Locale{constructor(n,e){this.name=e}}class Day extends Locale{constructor(n){super(n,"day")}}`
	expect(t, calls(t, src),
		[]string{"GET /api/tags/", "GET /api/tags/{p}/", "DELETE /api/documents/{p}/", "GET /api/documents/", "GET /api/config/"},
		[]string{"GET /api/config/tags/", "GET /api/day/"})
}

// TestMinifiedRouter: Nextcloud's apps call @nextcloud/router's helpers by
// the names a bundle exports them under (KT for generateOcsUrl), learned
// from the module that defines them; older bundles by name.
func TestMinifiedRouter(t *testing.T) {
	t.Parallel()
	router := `3814:(e,t,n)=>{"use strict";n.d(t,{Jv:()=>r,KT:()=>o,dC:()=>s});` +
		`const s=(e,t)=>{var n;return(null!=(n=null==t?void 0:t.baseURL)?n:i())+(e=>"/remote.php/"+e)(e)},` +
		`o=(e,t,n)=>{var s;const o=1===Object.assign({ocsVersion:2},n||{}).ocsVersion?1:2;return(null!=(s=null==n?void 0:n.baseURL)?s:i())+"/ocs/v"+o+".php"+a(e,t,n)},` +
		`r=(e,t,n)=>{const s=Object.assign({noRewrite:!1},n||{});return i()+"/index.php"+a(e,t,n)}}`
	app := `async function A(e){const s=(0,k.KT)("apps/files/api/v1")+"/openlocaleditor";await d.Ay.post(s,{path:e});` +
		`const u=await d.Ay.get((0,r.KT)("cloud/users/{userId}/details",{userId:e}));` +
		`await d.Ay.get((0,y.Jv)("/apps/files/api/v1/stats"));` +
		`c.a.get(Object(l.generateOcsUrl)("apps/user_status/api/v1",2)+"statuses/".concat(encodeURIComponent(t)))}`
	expect(t, calls(t, router, app),
		[]string{"POST /ocs/v2.php/apps/files/api/v1/openlocaleditor", "GET /ocs/v2.php/cloud/users/{p}/details",
			"GET /index.php/apps/files/api/v1/stats", "GET /ocs/v2.php/apps/user_status/api/v1statuses/{p}"}, nil)
}

// TestResourceHierarchy: OpenProject's API client: each resource class
// passes its segment to a base, defined later in the bundle and imported
// through webpack (i=n(67704), extends i.K2), whose parent builds the path
// on a base passed from object to object; the API root is named only in
// a template.
func TestResourceHierarchy(t *testing.T) {
	t.Parallel()
	src := `5000:(e,t,n)=>{"use strict";n.d(t,{x:()=>ApiV3MembershipsPaths});var i=n(67704),s=n(1);` +
		`class ApiV3MembershipsPaths extends i.K2{constructor(e,t){super(e,t,"memberships")}` +
		`list(e){return this.halResourceService.get(this.path+(0,s.Y)(e))}}},` +
		`6000:(e,t,n)=>{"use strict";n.d(t,{q:()=>ApiV3UsersPaths});var i=n(67704);` +
		`class ApiV3UsersPaths extends i.K2{constructor(e,t){super(e,t,"users")}get(){return this.http.get(this.path)}}},` +
		`67704:(e,t,n)=>{"use strict";n.d(t,{K2:()=>ApiV3ResourceCollection});var r=n(67705);` +
		`class ApiV3ResourceCollection extends r.Z{constructor(e,t,n,i){super(t,n,i),this.apiRoot=e}}},` +
		`67705:(e,t,n)=>{"use strict";n.d(t,{Z:()=>SimpleResourceCollection});` +
		`class SimpleResourceCollection{constructor(e,t,n){this.basePath=e,this.segment=t,this.path=` + "`${this.basePath}/${t}`" + `}}},` +
		`7000:(e,t,n)=>{class ApiV3Paths{constructor(e){this.apiV3Base=` + "`${e}/api/v3`" + `}}}`
	expect(t, calls(t, src),
		[]string{"GET /api/v3/memberships", "GET /api/v3/users"},
		[]string{"GET /api/memberships"})
}

// TestCallForms: fetch with a method, jQuery's ajax, XHR, and a client's
// verbs with a template; what isn't a path on the site is left out.
func TestCallForms(t *testing.T) {
	t.Parallel()
	src := `fetch("/api/sessions/"+id,{method:"DELETE"});fetch("/api/feed");` +
		`$.ajax({url:"/admin/users.json",type:"POST",data:d});` +
		`x.open("PUT","/api/profile/avatar",!0);` +
		"axios.get(`/api/items/${id}/history?page=${p}`);" +
		`m.get("key");cache.delete(k);fetch("https://cdn.example.com/api/x");` +
		`http.get("/static/app.js");http.get("/");http.get("//other.example/api");http.get(u+"/x")`
	expect(t, calls(t, src),
		[]string{"DELETE /api/sessions/{p}", "GET /api/feed", "POST /admin/users.json", "PUT /api/profile/avatar", "GET /api/items/{p}/history"},
		[]string{"GET key", "GET /static/app.js", "GET /", "GET //other.example/api"})
	for _, c := range calls(t, src) {
		if strings.Contains(c, "cdn.example") || strings.HasPrefix(strings.SplitN(c, " ", 2)[1], "/{p}") {
			t.Errorf("unexpected %q", c)
		}
	}
}

// TestChunks: a webpack runtime's chunk map under its public path, and an
// ES build's imports.
func TestChunks(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("http://x.test/static/main.5046af47.js")
	rt := `n.p="/static/";n.u=e=>e+"."+{11:"5ada543d8439d319600a",312:"f12214e9d3f26d648b87",388:"4afe124650909ca2b3bc"}[e]+".js";` +
		`n.miniCssF=e=>e+"."+{11:"5ada543d8439d319600a",312:"f12214e9d3f26d648b87",388:"4afe124650909ca2b3bc"}[e]+".css";`
	maps, _ := Chunks([]byte(rt), u)
	if len(maps) != 1 {
		t.Fatalf("maps: %d, want 1 (the stylesheet map isn't one of scripts)", len(maps))
	}
	if got := maps[0].URL(1, 0).String(); got != "http://x.test/static/312.f12214e9d3f26d648b87.js" {
		t.Errorf("chunk URL %s", got)
	}
	es := `const a=()=>import("./Settings-4f2a1c.js");import{b}from"../shared/util-9a8b.js";` +
		`__vite__mapDeps(["assets/Admin-77aa.js","assets/Admin-77aa.css"]);import("https://cdn.example.com/x.js")`
	ev, _ := url.Parse("http://x.test/assets/index-1234.js")
	_, imports := Chunks([]byte(es), ev)
	var got []string
	for _, i := range imports {
		got = append(got, i.String())
	}
	expect(t, got, []string{"http://x.test/assets/Settings-4f2a1c.js", "http://x.test/shared/util-9a8b.js", "http://x.test/assets/Admin-77aa.js"},
		[]string{"https://cdn.example.com/x.js"})
}
