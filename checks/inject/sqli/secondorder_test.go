package sqli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// breaks reports where a value put in a single-quoted SQL string ends the
// string early (an unpaired quote), and what follows it: what MySQL's
// "near '...'" quotes.
func breaks(v string) (string, bool) {
	for i := 0; i < len(v); i++ {
		if v[i] != '\'' {
			continue
		}
		if i+1 < len(v) && v[i+1] == '\'' {
			i++
			continue
		}
		return v[i+1:], true
	}
	return "", false
}

// secondOrderApp stores values safely, and uses them unsafely elsewhere:
//
//   - /profile edits the display name; /inbox puts it in SQL and shows
//     MySQL's error, which quotes the value.
//   - /settings edits the signature; /digest puts it in SQL and, on an
//     error, quietly shows no entries (blind).
//   - /comments creates a comment each time; /stats puts every author in
//     SQL and answers 500 without saying why.
//   - /safe/profile edits a nickname that /safe/inbox uses with
//     parameters.
func secondOrderApp(t *testing.T) (*httptest.Server, func() (string, string, string)) {
	var mu sync.Mutex
	display, signature, nickname := "Alice Smith", "Cheers", "Al"
	var authors []string
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		fmt.Fprint(w, "<!doctype html><html><body><nav><a href='/'>home</a></nav>"+body+"</body></html>")
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/profile">Profile</a> <a href="/inbox">Inbox</a> <a href="/settings">Settings</a>
			<a href="/digest">Digest</a> <a href="/comments">Comments</a> <a href="/stats">Stats</a>
			<a href="/safe/profile">Safe profile</a> <a href="/safe/inbox">Safe inbox</a>`)
	})
	editForm := func(path, field string, get func() string, set func(string)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodPost {
				set(r.PostFormValue(field))
				http.Redirect(w, r, path, http.StatusSeeOther)
				return
			}
			page(w, fmt.Sprintf(`<form method="post" action="%s"><input name="%s" value="%s"><button>Save</button></form>`,
				path, field, html.EscapeString(get())))
		})
	}
	editForm("/profile", "display_name", func() string { return display }, func(v string) { display = v })
	editForm("/settings", "signature", func() string { return signature }, func(v string) { signature = v })
	editForm("/safe/profile", "nickname", func() string { return nickname }, func(v string) { nickname = v })
	mux.HandleFunc("/inbox", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if rest, bad := breaks(display); bad {
			w.WriteHeader(http.StatusInternalServerError)
			page(w, "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "+
				"for the right syntax to use near '"+html.EscapeString(rest)+"' ORDER BY sent' at line 1</p>")
			return
		}
		page(w, "<h1>Inbox for "+html.EscapeString(display)+"</h1><p>2 messages</p>")
	})
	mux.HandleFunc("/digest", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if _, bad := breaks(signature); bad {
			page(w, "<h1>Digest</h1><p>No entries.</p>")
			return
		}
		page(w, "<h1>Digest</h1><ul><li>Monday: 3 posts</li><li>Tuesday: 1 post</li></ul>")
	})
	mux.HandleFunc("/comments", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			authors = append(authors, r.PostFormValue("author"))
			http.Redirect(w, r, "/comments", http.StatusSeeOther)
			return
		}
		page(w, fmt.Sprintf(`<p>%d comments</p><form method="post" action="/comments"><input name="author"><textarea name="text"></textarea><button>Post</button></form>`, len(authors)))
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range authors {
			if _, bad := breaks(a); bad {
				w.WriteHeader(http.StatusInternalServerError)
				page(w, "<p>An error occurred.</p>")
				return
			}
		}
		page(w, "<p>Stats: fine</p>")
	})
	mux.HandleFunc("/safe/inbox", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		page(w, "<h1>Inbox for "+html.EscapeString(nickname)+"</h1><p>2 messages</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() (string, string, string) {
		mu.Lock()
		defer mu.Unlock()
		return display, signature, nickname
	}
}

func TestSecondOrder(t *testing.T) {
	t.Parallel()
	srv, state := secondOrderApp(t)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{}, sqli.SecondOrder{})
	got := map[string]finding.Finding{}
	for _, f := range enginetest.Find(rep, "inject.sqli.second-order") {
		got[f.Location.Parameter] = f
	}
	if f, ok := got["display_name"]; !ok || f.Confidence != finding.ConfidenceCertain || f.Evidence.Data["technique"] != "error-based" ||
		!strings.HasSuffix(f.Evidence.Data["used_at"], "/inbox") || f.Evidence.Data["dbms"] != "MySQL" {
		t.Errorf("display_name: %+v", f.Evidence.Data)
	}
	if f, ok := got["signature"]; !ok || f.Confidence != finding.ConfidenceFirm || f.Evidence.Data["technique"] != "toggled" ||
		!strings.HasSuffix(f.Evidence.Data["used_at"], "/digest") {
		t.Errorf("signature: %+v", f.Evidence.Data)
	}
	if len(got) != 2 {
		t.Errorf("findings: %v", len(got))
		for k, f := range got {
			t.Logf("%s %+v", k, f.Evidence.Data)
		}
	}
	// The edit forms are put back.
	if d, s, n := state(); d != "Alice Smith" || s != "Cheers" || n != "Al" {
		t.Errorf("not restored: %q %q %q", d, s, n)
	}
	// /stats failed after a comment was stored, with nothing naming it: a
	// lead, not a finding.
	var notes []string
	for _, c := range rep.Checks {
		if c.ID == "inject.sqli.second-order" {
			notes = c.Notes
		}
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "/stats") || strings.Contains(joined, "/inbox,") {
		t.Errorf("notes: %v", notes)
	}
}

// TestSecondOrderTypography: a comment is edited and shown with
// parameters, as WordPress shows one: quotes made curly (\' is \u2019, but
// \'\' one \u201d), a link without its double quotes, and an email address
// with random letters written as entities at each load. The page differs
// with the quotes doubled, and by itself, and neither is SQL. Beside it a
// page with the same decoration does put the value in SQL.
func TestSecondOrderTypography(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	author, link, sig := "Alice", "", "Cheers"
	texturize := strings.NewReplacer("''", "&#8221;", "'", "&#8217;", `"`, "&#8221;")
	mail := func() string {
		var b strings.Builder
		for _, c := range "siteadmin@lab.test" {
			if rand.IntN(2) == 0 { //nolint:gosec // decoration, not a secret
				fmt.Fprintf(&b, "&#%03d;", c)
			} else {
				b.WriteRune(c)
			}
		}
		return b.String()
	}
	list := func() string {
		var b strings.Builder
		for i := range 4 {
			m := mail()
			fmt.Fprintf(&b, "<li id=\"c%d\"><a href=\"mailto:%s\">%s</a>\n<p>Comment number %d</p></li>\n", i, m, m, i)
		}
		return b.String()
	}
	var items strings.Builder
	for i := range 80 {
		fmt.Fprintf(&items, "<p>Menu item %c%c</p>\n", 'a'+i/26, 'a'+i%26)
	}
	menu := items.String()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><html><body><nav><a href='/'>home</a></nav>\n"+menu+body+"\n<footer>Lab</footer></body></html>")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/edit">Edit</a> <a href="/comments">Comments</a> <a href="/sig">Signature</a> <a href="/digest">Digest</a>`)
	})
	mux.HandleFunc("/edit", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			author, link = r.PostFormValue("author"), r.PostFormValue("link")
			http.Redirect(w, r, "/comments", http.StatusSeeOther)
			return
		}
		page(w, fmt.Sprintf(`<form method="post" action="/edit"><input name="author" value="%s"><input name="link" value="%s"><button>Save</button></form>`,
			html.EscapeString(author), html.EscapeString(link)))
	})
	mux.HandleFunc("/comments", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		row := "<li id=\"mine\">\n<strong>" + texturize.Replace(author) + "</strong>\n<a href=\"http://" +
			strings.NewReplacer(`"`, "", "'", "&#039;").Replace(link) + "\">link</a>\n<p>Hello</p></li>\n"
		// Sorted by author, the others' being siteadmin.
		rows := row + list()
		if strings.ToLower(author) > "siteadmin" {
			rows = list() + row
		}
		page(w, "<h1>Comments</h1><ul>\n"+rows+"</ul>")
	})
	mux.HandleFunc("/sig", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			sig = r.PostFormValue("signature")
			http.Redirect(w, r, "/sig", http.StatusSeeOther)
			return
		}
		page(w, fmt.Sprintf(`<form method="post" action="/sig"><input name="signature" value="%s"><button>Save</button></form>`, html.EscapeString(sig)))
	})
	mux.HandleFunc("/digest", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body := "<h1>Digest of " + texturize.Replace(sig) + "</h1><ul>\n" + list() + "</ul>"
		if _, bad := breaks(sig); !bad {
			body += "<ul>\n<li>Monday: 3 posts</li>\n<li>Tuesday: 1 post</li></ul>"
		}
		page(w, body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{}, sqli.SecondOrder{})
	found := false
	for _, f := range enginetest.Find(rep, "inject.sqli.second-order") {
		if f.Location.Parameter == "signature" && strings.HasSuffix(f.Evidence.Data["used_at"], "/digest") {
			found = true
			continue
		}
		t.Errorf("false finding: %s %+v", f.Location.Parameter, f.Evidence.Data)
	}
	if !found {
		t.Error("the digest's use of the signature wasn't found")
	}
}

// TestSecondOrderDerived: a color and a digest a page makes of a stored
// name differ for any two names (Kimai's avatars), without SQL.
func TestSecondOrderDerived(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	alias := "Lab"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			alias = r.PostFormValue("alias")
			http.Redirect(w, r, "/profile/edit", http.StatusFound)
			return
		}
		// One of a few, as from a palette: the name's own is again the doubled
		// quotes' (3 and 28 characters), and not the seed's (26).
		sum := sha256.Sum256([]byte{byte(len(alias) % 5)})
		h := hex.EncodeToString(sum[:])
		fmt.Fprintf(w, "<html><body><a href=\"/profile/edit\">Profile</a>\n<span class=\"avatar\" style=\"background-color: #%s; color: #ffffff\">A</span>\n"+
			"<img src=\"/avatar/%s?s=40\">\n<form method=\"post\" action=\"/profile/edit\"><input name=\"alias\" value=\"%s\"><button>Save</button></form></body></html>",
			h[:6], h[:32], html.EscapeString(alias))
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, sqli.SecondOrder{})
	if f := enginetest.Find(rep, "inject.sqli.second-order"); len(f) > 0 {
		t.Errorf("a derived value reported: %+v", f[0].Evidence.Data)
	}
}
