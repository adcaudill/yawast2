package ssti_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// render evaluates products in one template syntax, as an engine would.
func render(re *regexp.Regexp) func(string) string {
	return func(s string) string {
		return re.ReplaceAllStringFunc(s, func(m string) string {
			sub := re.FindStringSubmatch(m)
			a, _ := strconv.Atoi(sub[1])
			b, _ := strconv.Atoi(sub[2])
			return strconv.Itoa(a * b)
		})
	}
}

func TestSSTI(t *testing.T) {
	jinja := render(regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`))
	freemarker := render(regexp.MustCompile(`\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}`))
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/hello?name=x">a</a> <a href="/letter?greeting=x">b</a> <a href="/echo?q=x">c</a>`)
	})
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, jinja("Hello "+r.URL.Query().Get("name"))) })
	mux.HandleFunc("/letter", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, freemarker("Dear "+r.URL.Query().Get("greeting")))
	})
	// Reflects input (escaped) but evaluates nothing.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, html.EscapeString(r.URL.Query().Get("q"))) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, ssti.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["syntax"]
	}
	if got["/hello"] != "double-curly" || got["/letter"] != "dollar-curly" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}

// TestSSTIAfterRedirect: a form that saves a value and redirects to the
// page that shows it, evaluating #{...} there (Juice Shop's /profile).
func TestSSTIAfterRedirect(t *testing.T) {
	pug := render(regexp.MustCompile(`#\{\s*(\d+)\s*\*\s*(\d+)\s*\}`))
	var saved string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><p>`+pug(html.EscapeString(saved))+`</p><form method="post" action="/profile"><input name="username"><input type="submit"></form></html>`)
	})
	mux.HandleFunc("POST /profile", func(w http.ResponseWriter, r *http.Request) {
		saved = r.PostFormValue("username")
		http.Redirect(w, r, "/profile", http.StatusFound)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/profile">profile</a>`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, ssti.Check{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Location.Parameter+" "+f.Evidence.Data["syntax"])
	}
	if fmt.Sprint(got) != "[username hash-curly]" {
		t.Errorf("findings: %v", got)
	}
}

// TestNotShownNotTried: a value that comes back nowhere can't show a
// template's product: no template payloads are sent to it.
func TestNotShownNotTried(t *testing.T) {
	var mu sync.Mutex
	seen := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "%7B%7B") || strings.Contains(r.URL.RawQuery, "%24%7B") {
			mu.Lock()
			seen++
			mu.Unlock()
		}
		fmt.Fprint(w, "<p>Saved.</p>")
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/save?note=hello">s</a>`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, ssti.Check{})
	mu.Lock()
	defer mu.Unlock()
	if seen != 0 {
		t.Errorf("%d template payloads sent to a value shown nowhere", seen)
	}
}
