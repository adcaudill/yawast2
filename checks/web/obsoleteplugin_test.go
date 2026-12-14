package web

import (
	"fmt"
	"net/http"
	"testing"
)

func TestObsoletePlugin(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ html, want string }{
		{`<object type="application/x-shockwave-flash" data="/intro.swf"></object>`, "Adobe Flash"},
		{`<embed src="/media/movie.swf" width="400">`, "Adobe Flash"},
		{`<object classid="clsid:D27CDB6E-AE6D-11cf-96B8-444553540000"><param name="movie" value="banner.swf?v=2"></object>`, "Adobe Flash"},
		{`<object data="data:application/x-silverlight-2," type="application/x-silverlight-2"></object>`, "Microsoft Silverlight"},
		{`<applet code="Clock.class" width="200"></applet>`, "Java applet"},
		{`<object classid="clsid:6BF52A52-394A-11d3-B153-00C04F79FAA6"></object>`, "ActiveX control"},
		// Mentions aren't uses.
		{`<p>We removed our Flash intro (intro.swf) years ago.</p>`, ""},
		{`<!-- <embed src="old.swf"> -->`, ""},
		{`<script>if (navigator.plugins["Shockwave Flash"]) { document.write('<embed src="x.swf">') }</script>`, ""},
		{`<object type="application/pdf" data="/terms.pdf"></object>`, ""},
		{`<a href="/files/swf-archive.zip">archive</a>`, ""},
	} {
		if got, _ := obsoletePlugin([]byte(c.html)); got != c.want {
			t.Errorf("%s: %q, want %q", c.html, got, c.want)
		}
	}
}

func TestObsoletePluginFinding(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/intro":
			fmt.Fprint(w, `<html><body><embed src="/intro.swf"><embed src="/outro.swf"></body></html>`)
		default:
			fmt.Fprint(w, `<html><body><a href="/intro">Intro</a></body></html>`)
		}
	})
	fs := rules(scan(t, h, false, Content{}))[ruleObsoletePlugin]
	if len(fs) != 1 || fs[0].Evidence.Data["technology"] != "Adobe Flash" {
		t.Fatalf("%+v", fs)
	}
}
