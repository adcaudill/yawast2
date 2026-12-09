package xss_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// webOnly is a common incomplete check: http(s) or a path, so javascript:
// is refused and any host is not.
func webOnly(q string) string {
	l := strings.ToLower(q)
	if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(q, "/") {
		return q
	}
	return "/"
}

// localOnly accepts the site's own paths.
func localOnly(q string) string {
	if strings.HasPrefix(q, "/") && !strings.HasPrefix(q, "//") {
		return q
	}
	return "/"
}

var cssSafe = regexp.MustCompile(`^#?[0-9a-zA-Z]{1,20}$`)

// goCSS stands in for Go's html/template, which replaces CSS it can't
// vouch for with ZgotmplZ.
func goCSS(q string) string {
	if cssSafe.MatchString(q) {
		return q
	}
	return "ZgotmplZ"
}

var hijackHandlers = map[string]func(q string) string{
	"/style-attr":      func(q string) string { return `<div style="color: ` + html.EscapeString(q) + `">x</div>` },
	"/style-attr-str":  func(q string) string { return `<div style="font-family: '` + html.EscapeString(q) + `'">x</div>` },
	"/style-attr-safe": func(q string) string { return `<div style="color: ` + goCSS(q) + `">x</div>` },
	"/style-block": func(q string) string {
		return `<style>.b { background: ` + html.EscapeString(q) + `; }</style><div class="b">x</div>`
	},
	"/style-block-safe": func(q string) string { return `<style>.b { background: ` + goCSS(q) + `; }</style>` },
	"/stylesheet":       func(q string) string { return `<link rel="stylesheet" href="` + html.EscapeString(q) + `">` },
	"/preload":          func(q string) string { return `<link rel="preload" as="image" href="` + html.EscapeString(q) + `">` },
	"/image":            func(q string) string { return `<img src="` + html.EscapeString(q) + `">` },
	"/link":             func(q string) string { return `<a href="` + html.EscapeString(webOnly(q)) + `">back</a>` },
	"/link-safe":        func(q string) string { return `<a href="` + html.EscapeString(localOnly(q)) + `">back</a>` },
	"/form": func(q string) string {
		return `<form method="post" action="` + html.EscapeString(webOnly(q)) + `"><input name="email"></form>`
	},
	"/form-password": func(q string) string {
		return `<form method="post" action="` + html.EscapeString(webOnly(q)) + `"><input name="u"><input type="password" name="p"></form>`
	},
	"/formaction": func(q string) string {
		return `<form method="post" action="/x"><input type="password" name="p"><button formaction="` + html.EscapeString(webOnly(q)) + `">go</button></form>`
	},
	"/form-safe": func(q string) string {
		return `<form method="post" action="` + html.EscapeString(localOnly(q)) + `"></form>`
	},
	"/base-script": func(q string) string {
		return `<base href="` + html.EscapeString(webOnly(q)) + `"><script src="/js/app.js"></script>`
	},
	"/base-links": func(q string) string {
		return `<base href="` + html.EscapeString(webOnly(q)) + `"><a href="about">about</a>`
	},
	"/base-absolute-only": func(q string) string {
		return `<base href="` + html.EscapeString(webOnly(q)) + `"><script src="https://cdn.example/x.js"></script>`
	},
	"/script-src": func(q string) string { return `<script src="` + html.EscapeString(webOnly(q)) + `"></script>` },
}

// want: rule and context per path; absent paths must have no finding.
var hijackWant = map[string][2]string{
	"/style-attr":         {"inject.css.reflected", "style-attribute"},
	"/style-attr-str":     {"inject.css.reflected", "style-attribute"},
	"/style-block":        {"inject.css.reflected", "style-element"},
	"/stylesheet":         {"inject.css.reflected", "stylesheet-import"},
	"/link":               {"inject.link.reflected", "url-attribute"},
	"/form":               {"inject.form-action.reflected", "url-attribute"},
	"/form-password":      {"inject.form-action.credentials", "url-attribute"},
	"/formaction":         {"inject.form-action.credentials", "url-attribute"},
	"/base-script":        {"inject.xss.reflected", "base-href"},
	"/base-links":         {"inject.link.reflected", "base-href"},
	"/base-absolute-only": {"inject.link.reflected", "base-href"},
	"/script-src":         {"inject.xss.reflected", "script-src"},
}

func TestHijacking(t *testing.T) {
	mux := http.NewServeMux()
	var links []string
	for path, h := range hijackHandlers {
		links = append(links, `<a href="`+path+`?q=/start">x</a>`)
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "<html><head></head><body>"+h(r.URL.Query().Get("q"))+"</body></html>")
		})
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Join(links, "\n")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 50, MaxDepth: 2}, xss.Check{})
	got := map[string][2]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[path] = [2]string{f.RuleID, f.Evidence.Data["context"]}
		if f.Evidence.Payload == "" || f.Evidence.Highlight == "" {
			t.Errorf("%s: missing payload/highlight evidence", path)
		}
	}
	for path, w := range hijackWant {
		if got[path] != w {
			t.Errorf("%s: %v, want %v", path, got[path], w)
		}
	}
	for path, g := range got {
		if _, ok := hijackWant[path]; !ok {
			t.Errorf("false positive: %s %v", path, g)
		}
	}
}
