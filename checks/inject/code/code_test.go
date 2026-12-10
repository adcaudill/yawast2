package code_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/code"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// These stand in for the interpreters (test/labs/code has the real ones):
// each takes the value after "friend" and acts on the constructs it knows.

var (
	phpRev = regexp.MustCompile(`^'\.strrev\('([a-z]+)'\)\.'$`)
)

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func rest(r *http.Request) string {
	return strings.TrimPrefix(r.URL.Query().Get("name"), "friend")
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	// A JavaScript sandbox evaluating the whole value, its result unseen
	// (Juice Shop's B2B orderLinesData with notevil): only its parser's
	// errors show. A value that's a JSON array or an empty string parses.
	mux.HandleFunc("/sandbox", func(w http.ResponseWriter, r *http.Request) {
		// What parses: a JSON array of numbers, or an empty string.
		s := r.URL.Query().Get("lines")
		if !regexp.MustCompile(`^(?:\[[0-9,]*\]|''|"")$`).MatchString(s) {
			http.Error(w, "Error: Line 1: Unexpected token ILLEGAL\n    at throwError (/app/node_modules/notevil/node_modules/esprima/esprima.js:1161:21)", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"orderNo":"42"}`)
	})
	// PHP: eval('$m = \'Hello, ' . $name . '\';'), output shown.
	mux.HandleFunc("/php", func(w http.ResponseWriter, r *http.Request) {
		s := rest(r)
		switch m := phpRev.FindStringSubmatch(s); {
		case s == "":
			fmt.Fprint(w, "<p>Hello, friend</p>")
		case m != nil:
			fmt.Fprint(w, "<p>Hello, friend"+reverse(m[1])+"</p>") //nolint:gosec // a test server: the evaluated result, unescaped as PHP's would be
		default:
			fmt.Fprint(w, "<b>Parse error</b>: syntax error in <b>/var/www/html/greet.php(1) : eval()'d code</b> on line <b>1</b>")
		}
	})
	// Python: exec("x = '" + name + "'"), output not shown, str(e) shown.
	mux.HandleFunc("/python-errors", func(w http.ResponseWriter, r *http.Request) {
		s := rest(r)
		if strings.Count(s, "'")%2 == 1 {
			w.WriteHeader(500)
			fmt.Fprint(w, "<p>Error: unterminated string literal (detected at line 1) (&lt;string&gt;, line 1)</p>")
			return
		}
		fmt.Fprint(w, "<p>Saved.</p>")
	})
	// Node.js: vm.runInNewContext("x = '" + name + "'"), nothing shown,
	// 500 on any error: only JavaScript's own constructs parse.
	mux.HandleFunc("/node-blind", func(w http.ResponseWriter, r *http.Request) {
		switch rest(r) {
		case "", "'+(()=>'')()+'", "'+[].map(x=>x).join('')+'":
			fmt.Fprint(w, "<p>Thanks.</p>")
		default:
			w.WriteHeader(500)
			fmt.Fprint(w, "<p>Something went wrong.</p>")
		}
	})
	// SQL injection, not code: a quote breaks the query, and so does
	// every language's construct.
	mux.HandleFunc("/sql", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(rest(r), "'") && rest(r) != "''" {
			w.WriteHeader(500)
			fmt.Fprint(w, "<p>Search failed.</p>")
			return
		}
		fmt.Fprint(w, "<p>2 results</p>")
	})
	// Reflected, never evaluated.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<p>You said "+r.URL.Query().Get("name")+"</p>") //nolint:gosec // a test server that reflects, by design
	})
	// A calculator with a math parser: products, never strings.
	mux.HandleFunc("/calc", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<p>Result: 42</p>")
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		for _, p := range []string{"/php", "/python-errors", "/node-blind", "/sql", "/echo"} {
			fmt.Fprintf(w, `<a href="%s?name=friend">x</a>`, p)
		}
		fmt.Fprint(w, `<a href="/calc?expr=6*7">calc</a><a href="/sandbox?lines=[1,2]">sandbox</a>`)
	})
	return httptest.NewServer(mux)
}

func TestCodeInjection(t *testing.T) {
	srv := newApp()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, code.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		path, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		d := f.Evidence.Data
		got[path] = d["language"] + ": " + d["technique"] + " (" + d["context"] + ")"
	}
	want := map[string]string{
		"/php":           "PHP: evaluation (single-quoted string)",
		"/python-errors": "Python: error (single-quoted string)",
		"/node-blind":    "JavaScript (Node.js): syntax (single-quoted string)",
		"/sandbox":       "JavaScript (Node.js): error (whole value)",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %q, want %q", p, got[p], w)
		}
	}
	for p, g := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("false positive: %s %s", p, g)
		}
	}
}

// TestStackRulesOut: on a site that shows PHP for certain, the other
// languages' payloads aren't sent.
func TestStackRulesOut(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.3.1")
		mu.Lock()
		sent = append(sent, r.URL.RawQuery)
		mu.Unlock()
		fmt.Fprint(w, `<a href="/x?name=friend">x</a>`)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 2}, code.Check{})
	for _, q := range sent {
		if strings.Contains(q, "reverse") || strings.Contains(q, "lambda") || strings.Contains(q, "Array.from") {
			t.Errorf("sent another language's payload on a PHP site: %s", q)
		}
	}
	noted := false
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			noted = noted || strings.Contains(n, "skipped Python, Perl, Ruby, JavaScript (Node.js) payloads")
		}
	}
	if !noted {
		t.Error("no note of the skipped languages")
	}
}

// TestSyntaxNotInferredOnAnotherLanguage: a branch name's validator that
// rejects ")" looks like a broken expression; on a site whose stack firmly
// shows Go (Gitea's cookie), the syntax test doesn't infer Perl from it.
// Without that, it still would: the test applies where the stack is unknown.
func TestSyntaxNotInferredOnAnotherLanguage(t *testing.T) {
	for _, tc := range []struct {
		cookie string
		want   int
	}{{"i_like_gitea", 0}, {"session", 1}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/branch", func(w http.ResponseWriter, r *http.Request) {
			// Unbalanced quotes or parentheses: what Gitea answered as a
			// broken expression would be.
			if n := r.URL.Query().Get("name"); strings.Count(n, `"`)%2 == 1 || strings.Count(n, "'")%2 == 1 ||
				strings.Count(n, "(") != strings.Count(n, ")") {
				fmt.Fprint(w, "<html><p>Invalid branch name.</p></html>")
				return
			}
			fmt.Fprint(w, "<html><p>Branch ready.</p></html>")
		})
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: tc.cookie, Value: "abc", Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			fmt.Fprint(w, `<a href="/branch?name=feature">b</a>`)
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, code.Check{})
		var got int
		for _, f := range enginetest.Find(rep, "inject.code") {
			if f.Evidence.Data["technique"] == "syntax" {
				got++
			}
		}
		if got != tc.want {
			t.Errorf("%s: %d syntax findings, want %d", tc.cookie, got, tc.want)
		}
		srv.Close()
	}
}
