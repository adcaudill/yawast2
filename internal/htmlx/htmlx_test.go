package htmlx_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

func TestParse(t *testing.T) {
	base, _ := url.Parse("http://x.test/dir/page")
	links, forms := htmlx.Parse(base, []byte(`
		<a href="other#frag">o</a><a href="/abs">a</a><a href="mailto:a@b">m</a>
		<a href="other">dup</a><script src="//cdn.test/x.js"></script>
		<form><input name="q"><textarea name="msg"></textarea><button>Go</button></form>`))

	want := []string{"http://x.test/dir/other", "http://x.test/abs", "http://cdn.test/x.js"}
	if len(links) != len(want) {
		t.Fatalf("links = %v", links)
	}
	for i, w := range want {
		if links[i].String() != w {
			t.Errorf("link %d = %s, want %s", i, links[i], w)
		}
	}

	if len(forms) != 1 {
		t.Fatalf("forms = %d", len(forms))
	}
	f := forms[0]
	if f.Method != "GET" || f.Action.String() != base.String() || len(f.Fields) != 2 {
		t.Errorf("form = %+v", f)
	}
	if f.Fields[1].Type != "textarea" {
		t.Errorf("field types = %+v", f.Fields)
	}
}

func TestTitle(t *testing.T) {
	for body, want := range map[string]string{
		"<html><head><title>\n  Index of /uploads\n</title></head></html>": "Index of /uploads",
		"<p>no title</p>": "",
		"<svg><title>icon</title></svg><title>Page</title>": "icon",
		"<title></title>": "",
	} {
		if got := htmlx.Title([]byte(body)); got != want {
			t.Errorf("Title(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestInlineScripts(t *testing.T) {
	body := []byte(`<script>var a = 1;</script><script src="/x.js"></script>` +
		`<script type="application/ld+json">{"a":1}</script><script type="module">import x from "./y.js";</script>` +
		`<script type="text/template"><b>{{x}}</b></script><p>text</p>`)
	got := htmlx.InlineScripts(body)
	if len(got) != 2 || got[0] != "var a = 1;" || got[1] != `import x from "./y.js";` {
		t.Errorf("%q", got)
	}
}

func TestMetaCSP(t *testing.T) {
	body := []byte(`<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'">` +
		`<meta http-equiv="Content-Security-Policy-Report-Only" content="script-src 'none'"></head>` +
		`<body><meta http-equiv="content-security-policy" content="script-src *"></body></html>`)
	if got := htmlx.MetaCSP(body); len(got) != 1 || got[0] != "default-src 'self'" {
		t.Errorf("%q", got)
	}
}

func TestClientRendered(t *testing.T) {
	cases := []struct {
		name, body string
		needed     bool
	}{
		{"React shell", `<html><head><title>App</title><script type="module" src="/assets/index-abc.js"></script></head><body><div id="root"></div></body></html>`, true},
		{"Angular shell", `<html><body><app-root ng-version="17.0.0"></app-root><script src="main.js"></script></body></html>`, true},
		// As served (ng-version is added once it runs): Juice Shop.
		{"Angular shell as served", `<html><body class="theme">
  <app-root></app-root>
<script src="polyfills.js" type="module"></script><script src="main.js" type="module"></script></body></html>`, true},
		// WebGoat's start page: a header, menus, and links to its lessons'
		// routes, which its script draws.
		{"links to client-side routes", `<html><body><h1>WebGoat</h1><p>` + strings.Repeat("Text. ", 100) +
			`</p><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>` +
			`<a href="/WebGoat/start.mvc?lang=en#lesson/WebGoatIntroduction.lesson">en</a><script src="js/libs/require.min.js"></script></body></html>`, true},
		// Ghost's admin: an Ember app that draws into <body>, which holds a
		// loading indicator and scripts.
		{"Ember app", `<html><head><title>Ghost Admin</title><meta name="ghost-admin/config/environment" content="%7B%7D" /></head>` +
			`<body><div class="ember-load-indicator"><video><source src="loader.mp4"></video></div><div id="ember-basic-dropdown-wormhole"></div>` +
			`<script src="assets/vendor.js"></script><script src="assets/ghost.js"></script></body></html>`, true},
		{"nothing but scripts", `<html><body><div class="spinner"></div><script src="/bundle.js"></script></body></html>`, true},
		{"a short page of text", `<html><body><p>Thanks!</p><a href="/">Home</a><script src="/analytics.js"></script></body></html>`, false},
		{"anchors on the page", `<html><body><p>` + strings.Repeat("Text. ", 100) + `</p><a href="#top">top</a><a href="#section-2">s</a><script src="/x.js"></script></body></html>`, false},
		{"a custom element with content", `<html><body><site-header><h1>Shop</h1></site-header><p>` + strings.Repeat("Real content here. ", 40) +
			`</p><script src="/app.js"></script></body></html>`, false},
		{"noscript", `<html><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="mount"></div><script src="/static/js/main.js"></script></body></html>`, true},
		{"server-rendered Next.js", `<html><body><div id="__next"><h1>Welcome</h1><p>` + strings.Repeat("Real content here. ", 40) +
			`</p><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a></div><script src="/_next/main.js"></script></body></html>`, false},
		{"plain page", `<html><body><h1>Hello</h1><p>Text</p><a href="/x">x</a></body></html>`, false},
		{"a loading screen in a custom element (Paperless-ngx)", `<html><head><script src="/static/frontend/en-US/main.js"></script></head>` +
			`<body><pngx-root><script>setTimeout(() => {}, 8000)</script><div class="app-loader"><svg></svg><h6>Paperless-ngx is loading...</h6>` +
			`<div class="warning hide">Still here?! Hmm, something might be wrong. <a href="https://docs.paperless-ngx.com">Here's a link to the docs.</a></div>` +
			`</div></pngx-root></body></html>`, true},
		{"a custom element with content about loading trucks", `<html><body><site-header><h1>Shipping</h1></site-header><p>` +
			strings.Repeat("Loading docks and real content here. ", 30) + `</p><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>` +
			`<script src="/x.js"></script></body></html>`, false},
		{"an in-page Vue template (Wiki.js)", `<html><head><script src="/_assets/js/app.js"></script></head><body><div id="root">` +
			`<page locale="en" path="guides/faq" title="FAQ" :tags="[]"><template slot="contents"><div><h1>FAQ</h1><p>` +
			strings.Repeat("Real content here. ", 40) + `<a href="/guides/faq">link</a></p></div></template></page></div></body></html>`, true},
		{"server-rendered Nuxt (scoped styles)", `<html><body><div id="__nuxt"><div data-v-3a1b2c><h1>Welcome</h1><p>` +
			strings.Repeat("Real content here. ", 40) + `</p><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a></div></div>` +
			`<script src="/_nuxt/app.js"></script></body></html>`, false},
		{"shell without scripts", `<html><body><div id="root"></div></body></html>`, false},
		{"login page with form", `<html><body><div id="app"></div><form action="/login"><input name="u"></form><script src="/app.js"></script></body></html>`, false},
	}
	for _, c := range cases {
		if got := htmlx.ClientRendered([]byte(c.body)); got.Needed != c.needed {
			t.Errorf("%s: %+v, want needed=%v", c.name, got, c.needed)
		}
	}
}

// TestEmptyHref: an anchor with an empty href is a script's control, not
// a link to the page (whose text would then say it signs out).
func TestEmptyHref(t *testing.T) {
	base, _ := url.Parse("https://example.com/settings")
	links, _ := htmlx.ParseLinks(base, []byte(`<a href="" data-url="/user/logout">Sign Out</a><a href="/home">Home</a>`))
	if len(links) != 1 || links[0].URL.Path != "/home" {
		t.Errorf("links: %+v", links)
	}
}

// TestScriptRedirect: the page a script sends the browser to is a link;
// other sites, and strings built from more, aren't.
func TestScriptRedirect(t *testing.T) {
	base, _ := url.Parse("http://x.test/")
	links, _ := htmlx.ParseLinks(base, []byte(`<script>
function loadnext() { if ("0" == "1") location.replace("http://evil.example/start.htm");
 else location.replace("start.htm"); }
top.location.href='/Main_Login.asp';
location = "/old.php" + id;
var s = "notes.html"; if (location == "/x.php") {}
</script>`))
	var got []string
	for _, l := range links {
		got = append(got, l.URL.String())
	}
	if want := "http://x.test/start.htm http://x.test/Main_Login.asp"; strings.Join(got, " ") != want {
		t.Errorf("links %v, want %v", got, want)
	}
}

// TestHandlerLinks: pages an event handler opens are links (DVWA's
// popUp('cookie-input.php')); other strings in scripts aren't.
func TestHandlerLinks(t *testing.T) {
	base, _ := url.Parse("http://x.test/vulnerabilities/sqli_blind/")
	body := `<a href="#" onclick="javascript:popUp('cookie-input.php');return false;">here to change your ID</a>
<button onclick="window.open('/help?topic=ids')">Help</button>
<div onmouseover="show('tooltip text'); track('click', 'x.y')">hover</div>
<input type="button" onclick="location.href='//evil.example/'" value="x">`
	links, _ := htmlx.ParseLinks(base, []byte(body))
	var got []string
	for _, l := range links {
		got = append(got, l.URL.String()+" | "+l.Text)
	}
	// The anchor's own href="#" is the page itself.
	want := []string{"http://x.test/vulnerabilities/sqli_blind/cookie-input.php | here to change your ID",
		"http://x.test/vulnerabilities/sqli_blind/ | here to change your ID", "http://x.test/help?topic=ids | Help"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("links:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestScriptPages: the pages a script's data lists are links (OpenEMR's
// menu); the addresses it sends requests to, and other strings, aren't.
func TestScriptPages(t *testing.T) {
	base, _ := url.Parse("https://example.com/main/tabs/main.php")
	links, _ := htmlx.ParseLinks(base, []byte(`<html><script>
var menu = [{"label":"Reports","url":"\/reports\/list.php?type=1","children":[]},{"label":"A new one","href":"/patients/new"},{"url":"new"}];
function openView() { dlgopen('../finder/select.php?from=' + id, '_blank'); }
$.post("save.php", data); $.ajax({ url: "ajax.php", type: "POST" }); xhr.open('POST', 'send.php'); form.action = "store.php";
var t = "text/x.php y", mime = "application/json", v = "1.2.php.x", re = "^a|b.php";
</script><script src="/app.js"></script></html>`))
	var got []string
	for _, l := range links {
		if l.Scripted {
			got = append(got, l.URL.RequestURI())
		}
	}
	want := []string{"/reports/list.php?type=1", "/patients/new", "/main/finder/select.php?from="}
	if !slices.Equal(got, want) {
		t.Errorf("pages %q, want %q", got, want)
	}
}

// TestUnknownInputType: a type that isn't one is text, as browsers take it
// (OpenEMR's type=entry).
func TestUnknownInputType(t *testing.T) {
	page, _ := url.Parse("http://lab.test/")
	_, forms := htmlx.Parse(page, []byte(`<form method="post"><input type="entry" name="city"><input type="email" name="mail"><input type="hidden" name="id"></form>`))
	var got []string
	for _, f := range forms[0].Fields {
		got = append(got, f.Type)
	}
	if want := []string{"text", "email", "hidden"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
