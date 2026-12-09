// The six pages in Go's html/template, which escapes by context: it
// replaces CSS it can't vouch for with ZgotmplZ, and filters URL schemes
// but not hosts.
package main

import (
	"html/template"
	"net/http"
	"strings"
	"time"
)

var pages = map[string]string{
	"/":          `<html><body><ul><li><a href="/theme?accent=teal">Theme</a></li><li><a href="/banner?bg=white">Banner</a></li><li><a href="/print?stylesheet=/static/print.css">Invoice</a></li><li><a href="/story?back=/">Story</a></li><li><a href="/signin?continue=/signin">Sign in</a></li><li><a href="/handbook/?base=/handbook/">Handbook</a></li></ul></body></html>`,
	"/theme":     `<html><body><div class="hero" style="border: 3px solid; border-color: {{.}}">Dashboard</div></body></html>`,
	"/banner":    `<html><head><style>.banner { padding: 16px; background: {{.}}; }</style></head><body><div class="banner">Maintenance on Saturday.</div></body></html>`,
	"/print":     `<html><head><link rel="stylesheet" href="{{.}}"></head><body><p>Invoice #10442</p></body></html>`,
	"/story":     `<html><body><p>Version 4.2 adds dark mode.</p><a href="{{.}}">Back</a></body></html>`,
	"/signin":    `<html><body><form method="post" action="{{.}}"><input name="username"><input type="password" name="password"><button>Sign in</button></form></body></html>`,
	"/handbook/": `<html><head><base href="{{.}}"></head><body><p>Chapter 1</p><script src="js/handbook.js"></script></body></html>`,
}

// webURL is the usual check: http(s) or a path (javascript: refused).
func webURL(v, def string) string {
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(v, "/") {
		return v
	}
	return def
}

func main() {
	param := map[string][2]string{
		"/theme": {"accent", "teal"}, "/banner": {"bg", "white"}, "/print": {"stylesheet", "/static/print.css"},
		"/story": {"back", "/"}, "/signin": {"continue", "/signin"}, "/handbook/": {"base", "/handbook/"},
	}
	for path, src := range pages {
		t := template.Must(template.New(path).Parse(src))
		http.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if path == "/" && r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			v := ""
			if p, ok := param[path]; ok {
				if v = r.URL.Query().Get(p[0]); v == "" {
					v = p[1]
				}
				if path == "/story" || path == "/signin" || path == "/handbook/" {
					v = webURL(v, p[1])
				}
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = t.Execute(w, v)
		})
	}
	http.HandleFunc("/handbook/js/handbook.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = w.Write([]byte("document.title = 'Handbook';"))
	})
	srv := &http.Server{Addr: ":8080", ReadHeaderTimeout: 10 * time.Second}
	_ = srv.ListenAndServe()
}
