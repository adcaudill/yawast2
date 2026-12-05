package htmlx_test

import (
	"net/url"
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
