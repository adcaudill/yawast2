package discovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// wordlistSite has linked content (/login, /static/app.js), unlinked
// content (/secret.txt, /uploads/), and answers any .php path with its home
// page (a soft 404 by extension).
func wordlistSite() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/":
			fmt.Fprint(w, `<html><title>Home</title><a href="/login">Log in</a><script src="/static/app.js"></script></html>`)
		case p == "/login":
			fmt.Fprint(w, `<html><form method="post"><input name="user"></form></html>`)
		case p == "/static/" || p == "/static/app.js":
			fmt.Fprint(w, "ok")
		case p == "/secret.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "internal notes")
		case p == "/uploads/":
			fmt.Fprint(w, `<html><title>Uploads</title><a href="/uploads/report?id=7">report</a></html>`)
		case p == "/uploads/report":
			fmt.Fprint(w, `<html>report</html>`)
		case strings.HasSuffix(p, ".php"):
			fmt.Fprint(w, `<html><title>Home</title><a href="/login">Log in</a><!-- `+inject.Token(6)+` --></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestWordlists(t *testing.T) {
	t.Parallel()
	srv := wordlistSite()
	defer srv.Close()
	settings := engine.Settings{
		FileWordlist: []string{"login", "secret.txt", "missing.txt", "index.php", "admin.php"},
		DirWordlist:  []string{"static", "uploads", "nothing"},
	}
	var pages, points []string
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, Wordlist{}, Wordlist{Dirs: true},
		Crawl{MaxPages: 20}, WordlistResults{}, capture{pages: &pages, points: &points})

	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleWordlist) {
		got[f.Key] = f.Evidence.Data["list"] + " " + f.Evidence.Data["title"]
	}
	want := map[string]string{"/secret.txt": "files ", "/uploads/": "dirs Uploads"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("reported %v, want %v (linked content and soft 404s are not reported)", got, want)
	}
	// Hits seed the crawl: the unlinked directory's page and its links.
	if s := " " + strings.Join(pages, " ") + " "; !strings.Contains(s, " /uploads/ ") || !strings.Contains(s, " /uploads/report ") {
		t.Errorf("wordlist hits not crawled: %v", pages)
	}
	if !strings.Contains(strings.Join(points, " "), "/uploads/report#id") {
		t.Errorf("parameters behind a wordlist hit not found: %v", points)
	}
}

func TestWordlistStopsWhenEverythingExists(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html>"+inject.Token(20)+"<br>"+inject.Token(20)+"</html>") // unlike any other response
	}))
	defer srv.Close()
	words := make([]string, maxWordlistHits*2)
	for i := range words {
		words[i] = fmt.Sprintf("w%d", i)
	}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{FileWordlist: words}, Wordlist{}, WordlistResults{})
	if len(rep.Findings) != 0 || len(rep.Checks) == 0 {
		t.Fatalf("findings: %v", enginetest.RuleIDs(rep))
	}
	for _, c := range rep.Checks {
		if c.ID == "discovery.wordlist.files" && (len(c.Notes) != 1 || !strings.Contains(c.Notes[0], "stopped after")) {
			t.Errorf("notes = %v", c.Notes)
		}
	}
}

// TestWordlistSoft404Suggestions: a not-found page that suggests pages
// for the word asked for differs for every word, but is still the
// not-found page; a real page is not.
func TestWordlistSoft404Suggestions(t *testing.T) {
	t.Parallel()
	layout := "<html>\n<head><title>Shop</title></head>\n<nav>Home | Products | Cart | Help</nav>\n" +
		"<h1>Sorry, we couldn't find that page</h1>\n<p>Try the search box above.</p>\n" +
		"<footer>(c) Shop</footer>\n<footer>Privacy | Terms | Contact</footer>\n<p>Follow us</p>\n" +
		"<p>Newsletter</p>\n<p>Gift cards</p>\n<p>Stores</p>\n<p>Careers</p>\n<p>Press</p>\n<p>Affiliates</p>\n" +
		"<p>Accessibility</p>\n<p>Sitemap</p>\n<p>Returns</p>\n<p>Shipping</p>\n%s\n</html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup.zip" {
			fmt.Fprint(w, "PK\x03\x04 a real archive")
			return
		}
		word := strings.Trim(r.URL.Path, "/") + "x"
		suggestion := "<p>Did you mean: " + strings.ToUpper(word[:1]) + " products?</p>" // differs per word
		if len(word) > 8 {
			suggestion = "<p>No suggestions</p>"
		}
		fmt.Fprintf(w, layout, suggestion)
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{FileWordlist: []string{"admin", "login", "backup.zip", "shop"}}, recon.Root{}, Wordlist{}, WordlistResults{})
	var got []string
	for _, f := range enginetest.Find(rep, ruleWordlist) {
		got = append(got, f.Key)
	}
	if fmt.Sprint(got) != "[/backup.zip]" {
		t.Errorf("hits: %v", got)
	}
}
