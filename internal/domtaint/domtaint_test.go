package domtaint

import (
	"strings"
	"testing"
)

func TestAnalyze(t *testing.T) {
	cases := []struct {
		name, src, want string // want: "kind sink source", or "" for no flow
	}{
		{"hash to innerHTML", `document.getElementById("o").innerHTML = location.hash.slice(1);`, "xss innerHTML location.hash"},
		{"via variables", `var h = decodeURIComponent(window.location.hash); var msg = "<b>" + h + "</b>"; el.innerHTML = msg;`, "xss innerHTML location.hash"},
		{"URLSearchParams", `const q = new URLSearchParams(location.search).get("q"); document.write("<p>" + q);`, "xss document.write location.search"},
		{"URL searchParams", `let u = new URL(document.URL); $("#r").html(u.searchParams.get("name"));`, "xss jQuery html() document.URL"},
		{"template literal", "const n = window.name; box.insertAdjacentHTML('beforeend', `<i>${n}</i>`);", "xss insertAdjacentHTML window.name"},
		{"eval", `eval("cfg=" + location.hash.substr(1))`, "xss eval location.hash"},
		{"setTimeout string", `setTimeout("go('" + document.referrer + "')", 10)`, "xss setTimeout document.referrer"},
		{"jQuery selector", `$(location.hash).show();`, "xss $() location.hash"},
		{"jQuery append", `$("#list").append(location.hash.slice(1));`, "xss jQuery append() location.hash"},
		{"redirect", `var next = new URLSearchParams(location.search).get("next"); if (next) { window.location = next; }`, "redirect location location.search"},
		{"redirect assign", `location.assign(location.hash.slice(1))`, "redirect location.assign location.hash"},
		{"arrow function", `window.addEventListener("hashchange", () => { out.innerHTML = location.hash; });`, "xss innerHTML location.hash"},
		{"later assignment", `var x; function show() { el.innerHTML = x; } x = location.search;`, "xss innerHTML location.search"},

		{"setAttribute href", `a.setAttribute("href", location.hash.slice(1));`, "xss setAttribute(href) location.hash"},
		{"setAttribute onclick", `d.setAttribute('onclick', location.hash.substr(1));`, "xss setAttribute(onclick) location.hash"},
		{"location object", `var payload = window.location; document.write(payload);`, "xss document.write location"},
		{"location object hash", `var l = document.location; el.innerHTML = l.hash;`, "xss innerHTML location.hash"},

		{"location object host", `var l = window.location; el.innerHTML = l.hostname;`, ""},
		{"setAttribute class", `d.setAttribute("class", location.hash);`, ""},
		{"reload without fragment", `window.location.href = window.location.href.split("#")[0];`, ""},
		{"new Function", `var p = window.location.hash.substr(1); d.addEventListener("click", new Function(p), false);`, "xss Function location.hash"},
		{"textContent is safe", `el.textContent = location.hash;`, ""},
		{"native append is text", `document.body.append(location.hash);`, ""},
		{"encoded", `el.innerHTML = encodeURIComponent(location.hash);`, ""},
		{"DOMPurify", `el.innerHTML = DOMPurify.sanitize(location.hash.slice(1));`, ""},
		{"numeric", `el.innerHTML = parseInt(location.hash.slice(1), 10);`, ""},
		{"length", `el.innerHTML = location.hash.length + " chars";`, ""},

		// Other sinks.
		{"cookie", `document.cookie = "lang=" + new URLSearchParams(location.search).get("lang") + "; path=/";`, "cookie document.cookie location.search"},
		{"cookie read is not a sink", `var c = document.cookie; el.textContent = location.hash;`, ""},
		{"document.domain", `document.domain = location.hash.slice(1);`, "document-domain document.domain location.hash"},
		{"document.domain constant", `document.domain = "example.com";`, ""},
		{"localStorage.setItem", `localStorage.setItem("theme", location.hash.slice(1));`, "storage localStorage.setItem location.hash"},
		{"sessionStorage property", `sessionStorage.returnTo = document.referrer;`, "storage sessionStorage document.referrer"},
		{"sessionStorage index", `sessionStorage["q"] = location.search;`, "storage sessionStorage location.search"},
		{"WebSocket host", `var h = new URLSearchParams(location.search).get("server"); new WebSocket("wss://" + h + "/feed");`, "websocket-url WebSocket location.search"},
		{"WebSocket template host", "new WebSocket(`wss://${location.hash.slice(1)}/live`);", "websocket-url WebSocket location.hash"},
		{"WebSocket whole URL", `new WebSocket(decodeURIComponent(location.hash.slice(1)));`, "websocket-url WebSocket location.hash"},
		{"WebSocket fixed host", `new WebSocket("wss://chat.example.com/room/" + location.hash.slice(1));`, ""},

		// Web messages.
		{"message to innerHTML", `window.addEventListener("message", function (e) { out.innerHTML = e.data; });`, "xss innerHTML message.data"},
		{"message arrow, JSON", `addEventListener("message", (ev) => { const m = JSON.parse(ev.data); location.href = m.url; });`, "redirect location message.data"},
		{"onmessage", `window.onmessage = function (e) { eval(e.data.code); };`, "xss eval message.data"},
		{"message origin checked", `window.addEventListener("message", function (e) { if (e.origin !== "https://app.example.com") return; out.innerHTML = e.data; });`, ""},
		{"message source checked", `window.addEventListener("message", (e) => { if (e.source !== frame.contentWindow) return; out.innerHTML = e.data; });`, ""},
		{"other events are not messages", `window.addEventListener("click", function (e) { out.innerHTML = e.data; });`, ""},
		{"host is not controlled", `el.innerHTML = location.hostname;`, ""},
		{"shadowed local", `var location = {hash: "x"}; el.innerHTML = location.hash;`, ""},
		{"other scope", `function a() { var q = location.hash; } function b() { var q = "x"; el.innerHTML = q; }`, ""},
		{"constant", `el.innerHTML = "<b>hi</b>"; location = "/home";`, ""},
		{"does not parse", `el.innerHTML = location.hash +;`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flows := Analyze(c.src)
			var got []string
			for _, f := range flows {
				got = append(got, f.Kind+" "+f.Sink+" "+f.Source)
			}
			if strings.Join(got, "; ") != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			for _, f := range flows {
				if f.Code == "" {
					t.Error("no code")
				}
			}
		})
	}
}

func TestClobbering(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, src, sink string
	}{
		{"script src", `var cfg = window.config || {}; var s = document.createElement("script"); s.src = cfg.url; document.body.appendChild(s);`, "src"},
		{"innerHTML", `let defaults = document.defaults ?? {}; el.innerHTML = defaults.banner;`, "innerHTML"},
		{"navigation", `var next = window.nextPage || "/home"; location = next;`, "location"},
		// Not clobberable, or no sink.
		// A global the script declares (top-level var): window.config is the
		// variable. Inside a function, the same var is local, and clobberable.
		{"declared", `var config = {url: "/x.js"}; var cfg = window.config || config; s.src = cfg.url;`, ""},
		{"local var", `function init() { var config = window.config || {}; s.src = config.url; }`, "src"},
		{"known global", `var nav = window.navigator || {}; el.innerHTML = nav.userAgent;`, ""},
		{"no fallback", `var cfg = window.config; s.src = cfg.url;`, ""},
		{"no sink", `var cfg = window.config || {}; console.log(cfg.url);`, ""},
	} {
		var got string
		for _, f := range Analyze(c.src) {
			if f.Kind == KindClobber {
				got = f.Sink
			}
		}
		if got != c.sink {
			t.Errorf("%s: sink %q, want %q", c.name, got, c.sink)
		}
	}
}
