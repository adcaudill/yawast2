package xss_test

import (
	"context"
	"encoding/csv"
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
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// storedApp keeps what's posted and shows it, in the ways the lab's
// applications do (test/labs/stored-xss).
type storedApp struct {
	mu       sync.Mutex
	entries  map[string][]string
	previews map[string]string
	logins   int
}

func (a *storedApp) add(kind, v string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries[kind] = append(a.entries[kind], v)
}

func (a *storedApp) list(kind string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.entries[kind]...)
}

func (a *storedApp) handler() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/guestbook">g</a><a href="/comments">c</a><a href="/profile">p</a><a href="/members">m</a>`+
			`<a href="/pictures">pic</a><a href="/filters">f</a><a href="/suggest">s</a><a href="/safe">safe</a><a href="/login">l</a>`+
			`<a href="/wiki">w</a><a href="/notes">n</a><a href="/contacts">ct</a><a href="/tasks">t</a>`+
			`<a href="/articles">a</a><a href="/drafts">d</a><a href="/reviews">Reviews</a>`)
	})
	// Shown raw on the same page.
	mux.HandleFunc("/guestbook", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.add("guestbook", r.FormValue("message"))
		}
		page(w, `<form method="post"><textarea name="message"></textarea><button>Sign</button></form>`+strings.Join(a.list("guestbook"), "<br>"))
	})
	// A token, a redirect, and a single-quoted attribute escaped without '.
	mux.HandleFunc("/comments", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("token") != "t0k3n" {
				http.Error(w, "bad token", 400)
				return
			}
			a.add("comments", r.FormValue("comment"))
			http.Redirect(w, r, "/comments?posted=1", http.StatusSeeOther)
			return
		}
		var rows []string
		for _, c := range a.list("comments") {
			rows = append(rows, "<p title='"+strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(c)+"'>x</p>")
		}
		page(w, `<form method="post"><input type="hidden" name="token" value="t0k3n"><textarea name="comment"></textarea><button>Post</button></form>`+strings.Join(rows, ""))
	})
	// Saved on one page, shown in a script on another: quotes escaped.
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.add("profile", r.FormValue("display_name"))
		}
		page(w, `<form method="post"><input name="display_name"><input type="hidden" name="user_id" value=""><button>Save</button></form>`)
	})
	mux.HandleFunc("/members", func(w http.ResponseWriter, _ *http.Request) {
		var names []string
		for _, n := range a.list("profile") {
			names = append(names, "'"+strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(n)+"'")
		}
		page(w, "<script>var members = ["+strings.Join(names, ",")+"];</script>")
	})
	// A preview, then Create (or a Cancel that deletes the preview).
	mux.HandleFunc("/pictures", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<form method="post" action="/pictures/preview"><textarea name="text"></textarea><button>Preview</button></form>`+
			strings.Join(a.list("pictures"), "<br>"))
	})
	mux.HandleFunc("POST /pictures/preview", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		id := strconv.Itoa(len(a.previews))
		a.previews[id] = r.FormValue("text")
		a.mu.Unlock()
		page(w, `<form method="post" action="/pictures/delete_preview"><input type="hidden" name="pid" value="`+id+`"><input type="submit" value="Cancel"></form>`+
			`<form method="post" action="/pictures/add"><input type="hidden" name="pid" value="`+id+`"><input type="submit" value="Create"></form>`)
	})
	mux.HandleFunc("POST /pictures/delete_preview", func(_ http.ResponseWriter, _ *http.Request) { panic("Cancel deletes: never pressed") })
	mux.HandleFunc("POST /pictures/add", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		t := a.previews[r.FormValue("pid")]
		a.mu.Unlock()
		a.add("pictures", t)
		http.Redirect(w, r, "/pictures", http.StatusSeeOther)
	})
	// Each save makes a filter with its own edit page (an attribute).
	mux.HandleFunc("/filters", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.add("filters", r.FormValue("name"))
		}
		var rows []string
		for i, n := range a.list("filters") {
			rows = append(rows, html.EscapeString(n)+`<form method="post" action="/filters/edit"><input type="hidden" name="id" value="`+strconv.Itoa(i)+`"><input type="submit" value="Edit"></form>`)
		}
		page(w, `<form method="post"><input name="name"><button>Save</button></form>`+strings.Join(rows, ""))
	})
	mux.HandleFunc("/filters/edit", func(w http.ResponseWriter, r *http.Request) {
		i, _ := strconv.Atoi(r.FormValue("id"))
		fs := a.list("filters")
		if i < 0 || i >= len(fs) {
			http.NotFound(w, r)
			return
		}
		page(w, `<input name="filter_name" value="`+strings.NewReplacer("<", "", ">", "").Replace(fs[i])+`">`)
	})
	// Held for moderation, and encoded: nothing to find.
	mux.HandleFunc("/suggest", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<form method="post"><textarea name="idea"></textarea><button>Suggest</button></form>`)
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.add("safe", r.FormValue("note"))
		}
		var rows []string
		for _, n := range a.list("safe") {
			rows = append(rows, html.EscapeString(n))
		}
		page(w, `<form method="post"><textarea name="note"></textarea><button>Add</button></form>`+strings.Join(rows, "<br>"))
	})
	// Markdown: escaped, then links drawn; the wiki takes any scheme, the
	// notes only http and https.
	mdLink := regexp.MustCompile(`\[([^\]]*)\]\(([^)\s]*)\)`)
	markdown := func(kind, field string, anyScheme bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				a.add(kind, r.FormValue(field))
			}
			var rows []string
			for _, n := range a.list(kind) {
				rows = append(rows, mdLink.ReplaceAllStringFunc(html.EscapeString(n), func(m string) string {
					p := mdLink.FindStringSubmatch(m)
					if !anyScheme && !strings.HasPrefix(p[2], "http://") && !strings.HasPrefix(p[2], "https://") {
						return p[1]
					}
					return `<a href="` + p[2] + `">` + p[1] + `</a>`
				}))
			}
			page(w, `<form method="post"><textarea name="`+field+`"></textarea><button>Save</button></form>`+strings.Join(rows, "<br>"))
		}
	}
	mux.HandleFunc("/wiki", markdown("wiki", "body", true))
	mux.HandleFunc("/notes", markdown("notes", "text", false))
	// Contacts and tasks, shown escaped, with CSV exports: the contacts'
	// writes cells as they are; the tasks' starts a formula with a quote.
	listed := func(kind, field, export string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				a.add(kind, r.FormValue(field))
			}
			var rows []string
			for _, n := range a.list(kind) {
				rows = append(rows, html.EscapeString(n))
			}
			page(w, `<form method="post"><input name="`+field+`"><button>Add</button></form>`+strings.Join(rows, "<br>")+`<a href="`+export+`">Export CSV</a>`)
		}
	}
	csvOf := func(kind string, guard bool) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", `attachment; filename="`+kind+`.csv"`)
			var b strings.Builder
			cw := csv.NewWriter(&b)
			_ = cw.Write([]string{"id", "name"})
			for i, n := range a.list(kind) {
				if guard && strings.ContainsAny(n[:min(1, len(n))], "=+-@") {
					n = "'" + n
				}
				_ = cw.Write([]string{strconv.Itoa(i), n})
			}
			cw.Flush()
			fmt.Fprint(w, b.String())
		}
	}
	mux.HandleFunc("/contacts", listed("contacts", "contact", "/contacts/export"))
	mux.HandleFunc("GET /contacts/export", csvOf("contacts", false))
	mux.HandleFunc("/tasks", listed("tasks", "task", "/tasks/export"))
	mux.HandleFunc("GET /tasks/export", csvOf("tasks", true))
	// Formatted text, its scripts taken out: all of what runs script
	// (BookStack's pages), and only script elements.
	rich := func(kind string, drop ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				a.add(kind, r.FormValue("article"))
			}
			var texts []string
			for _, text := range a.list(kind) {
				for _, d := range drop {
					text = regexp.MustCompile(d).ReplaceAllString(text, "")
				}
				texts = append(texts, text)
			}
			text := strings.Join(texts, "<hr>")
			// The last one's start, as the page's description, escaped.
			last := ""
			if l := a.list(kind); len(l) > 0 {
				last = l[len(l)-1]
			}
			page(w, `<meta name="description" content="`+html.EscapeString(last[:min(len(last), 14)])+`">`+
				`<form method="post"><textarea name="article"></textarea><button>Save</button></form>`+text)
		}
	}
	scripts := `(?is)<script\b.*?</script>`
	mux.HandleFunc("/articles", rich("articles", scripts, `(?i)\son\w+="[^"]*"`, `(?i)<a href="javascript:[^>]*>`, `(?is)<iframe[^>]*>`))
	mux.HandleFunc("/drafts", rich("drafts", scripts))
	// A script element, and all around it: other markup is kept without one.
	mux.HandleFunc("/reviews", rich("reviews", `(?is)<.*<script\b.*>`))
	// A sign-in: never seeded.
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.mu.Lock()
			a.logins++
			a.mu.Unlock()
		}
		page(w, `<form method="post"><input name="username"><input type="password" name="password"><button>Sign in</button></form>`)
	})
	return mux
}

func TestStored(t *testing.T) {
	app := &storedApp{entries: map[string][]string{}, previews: map[string]string{}}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}, xss.Stored{})
	got := map[string]string{}
	var csvs []string
	for _, f := range rep.Findings {
		if f.RuleID == "inject.csv" {
			csvs = append(csvs, strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Location.Parameter)
			continue
		}
		d := f.Evidence.Data
		src := strings.TrimPrefix(f.Location.URL, srv.URL)
		shown, _, _ := strings.Cut(strings.TrimPrefix(d["shown_at"], srv.URL), "?")
		got[src+" "+f.Location.Parameter] = shown + " " + d["context"] + " " + d["technique"] + " " + d["seen_by"]
	}
	want := map[string]string{
		"/guestbook message":     "/guestbook html seed anyone",
		"/comments comment":      "/comments attribute  anyone",
		"/profile display_name":  "/members raw-text inferred anyone",
		"/pictures/preview text": "/pictures html seed anyone",
		"/filters name":          "/filters/edit attribute  anyone",
		"/wiki body":             "/wiki markup markdown anyone",
		"/drafts article":        "/drafts html seed anyone",
		"/reviews article":       "/reviews html seed anyone",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %q, want %q", k, got[k], w)
		}
	}
	for k, g := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected: %s %s", k, g)
		}
	}
	if strings.Join(csvs, ",") != "/contacts contact" {
		t.Errorf("formula injection: %v", csvs)
	}
	if app.logins != 0 {
		t.Errorf("the sign-in form was submitted %d times", app.logins)
	}
	notes := ""
	for _, c := range rep.Checks {
		notes += strings.Join(c.Notes, " ")
	}
	if !strings.Contains(notes, "remove what it left") || !strings.Contains(notes, "POST /login") ||
		!strings.Contains(notes, "article in POST /articles is shown as HTML") {
		t.Errorf("notes: %s", notes)
	}
}

// makes makes n records with a form (or until held), as the checks before
// stored XSS do in a full scan.
type makes struct {
	form string
	n    int
}

func (makes) Meta() engine.Meta {
	return engine.Meta{ID: "test.makes", Name: "makes", Description: "test fixture", Phase: engine.PhaseActive, Intrusiveness: engine.Safe}
}

func (m makes) Run(ctx context.Context, env *engine.Env) error {
	for i := range m.n {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.form, strings.NewReader("name=x"+strconv.Itoa(i)))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if _, err := env.HTTP.Do(req); err != nil {
			return nil // held
		}
	}
	return nil
}

// manyRecords is a site that lists the items its form makes (shown
// encoded), then the versions of its one page, which each show the page's
// text as sent, on a page of their own (BookStack's revision history).
func manyRecords(t *testing.T) (*httptest.Server, func() int) {
	var mu sync.Mutex
	var items, versions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		at := func(prefix string, of []string) (string, bool) {
			n, err := strconv.Atoi(strings.TrimPrefix(p, prefix))
			if err != nil || n < 1 || n > len(of) {
				return "", false
			}
			return of[n-1], true
		}
		switch {
		case p == "/":
			fmt.Fprint(w, `<a href="/new">New</a> <a href="/edit">Edit</a>`)
			for i := range items {
				fmt.Fprintf(w, `<a href="/items/%d">item</a>`, i+1)
			}
			for i := range versions {
				fmt.Fprintf(w, `<a href="/versions/%d">version</a>`, i+1)
			}
		case p == "/new" && r.Method == http.MethodPost:
			items = append(items, r.FormValue("name"))
			http.Redirect(w, r, "/items/"+strconv.Itoa(len(items)), http.StatusFound)
		case p == "/new":
			fmt.Fprint(w, `<form method="post"><input name="name"><button>Create</button></form>`)
		case p == "/edit" && r.Method == http.MethodPost:
			versions = append(versions, r.FormValue("body"))
			http.Redirect(w, r, "/", http.StatusFound)
		case p == "/edit":
			fmt.Fprint(w, `<form method="post"><textarea name="body"></textarea><button>Save</button></form>`)
		default:
			if v, ok := at("/items/", items); ok {
				fmt.Fprint(w, "<p>"+html.EscapeString(v)+"</p>")
			} else if v, ok := at("/versions/", versions); ok {
				fmt.Fprint(w, "<div>"+v+"</div>")
			} else {
				http.NotFound(w, r)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() int { mu.Lock(); defer mu.Unlock(); return len(items) }
}

// TestStoredAmongManyRecords: the records a scan's tests made don't hide
// the page that shows a value as sent.
func TestStoredAmongManyRecords(t *testing.T) {
	t.Parallel()
	srv, _ := manyRecords(t)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive,
		recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, makes{srv.URL + "/new", 1200}, xss.Stored{})
	if f := enginetest.Find(rep, "inject.xss.stored"); len(f) != 1 || f[0].Location.Parameter != "body" {
		t.Errorf("findings: %+v, want body's", f)
	}
}

// TestStoredMaxRecords: with a limit on records, a check whose tests of a
// form weren't sent says so.
func TestStoredMaxRecords(t *testing.T) {
	t.Parallel()
	srv, made := manyRecords(t)
	opts := httpx.DefaultOptions()
	opts.CreationBudget = 5
	rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Intrusive, engine.Settings{}, opts,
		recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, makes{srv.URL + "/new", 50}, xss.Stored{})
	if n := made(); n != 5 {
		t.Errorf("%d records made, want 5", n)
	}
	noted := map[string]bool{}
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "--max-records") && strings.Contains(n, "POST /new (") {
				noted[c.ID] = true
			}
		}
	}
	if !noted["inject.xss.stored"] || !noted["test.makes"] {
		t.Errorf("checks noting the form not fully tested: %v", noted)
	}
}

// TestStoredPutsBack: a record edited to test it (a profile, some of its
// fields empty) has its own values again when the scan is over.
func TestStoredPutsBack(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	profile := map[string]string{"nick": "Lab Owner", "bio": "", "website": "https://lab.example/"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			for k := range profile {
				profile[k] = r.FormValue(k)
			}
			http.Redirect(w, r, "/settings/profile", http.StatusFound)
			return
		}
		fmt.Fprintf(w, `<a href="/settings/profile">Profile</a><div>%s</div><form method="post" action="/settings/profile"><input name="nick" value="%s">`+
			`<textarea name="bio">%s</textarea><input type="url" name="website" value="%s"><button>Update</button></form>`,
			profile["bio"], html.EscapeString(profile["nick"]), html.EscapeString(profile["bio"]), html.EscapeString(profile["website"]))
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, xss.Stored{})
	if f := enginetest.Find(rep, "inject.xss.stored"); len(f) != 1 || f[0].Location.Parameter != "bio" {
		t.Errorf("findings: %+v, want bio's", f)
	}
	mu.Lock()
	defer mu.Unlock()
	if profile["nick"] != "Lab Owner" || profile["bio"] != "" || profile["website"] != "https://lab.example/" {
		t.Errorf("left %q", profile)
	}
}

// TestStoredLeavesChoices: testing an edit form's text doesn't tick its
// boxes or change its choices (Kimai's profile, whose "requires a new
// password" box then sent every page to the password's).
func TestStoredLeavesChoices(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	nick, bio := "Lab Owner", ""
	var bad []string
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			posts++
			if r.Form.Has("requiresPasswordReset") || r.Form.Get("theme") != "dark" || strings.Join(r.Form["team[]"], ",") != "2,3" {
				bad = append(bad, r.Form.Encode())
			}
			nick, bio = r.FormValue("nick"), r.FormValue("bio")
			http.Redirect(w, r, "/profile/edit", http.StatusFound)
			return
		}
		fmt.Fprintf(w, `<a href="/profile/edit">Profile</a><div>%s</div><form method="post" action="/profile/edit"><input name="nick" value="%s"><textarea name="bio">%s</textarea>`+
			`<input type="checkbox" name="requiresPasswordReset" value="1"><input type="radio" name="theme" value="light"><input type="radio" name="theme" value="dark" checked>`+
			`<input type="checkbox" name="team[]" value="1"><input type="checkbox" name="team[]" value="2" checked><input type="checkbox" name="team[]" value="3" checked>`+
			`<button>Save</button></form>`, bio, html.EscapeString(nick), html.EscapeString(bio))
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, xss.Stored{})
	if f := enginetest.Find(rep, "inject.xss.stored"); len(f) != 1 || f[0].Location.Parameter != "bio" {
		t.Errorf("findings: %+v, want bio's", f)
	}
	mu.Lock()
	defer mu.Unlock()
	if posts == 0 || len(bad) > 0 {
		t.Errorf("%d of %d submissions changed a choice: %.300q", len(bad), posts, bad)
	}
}
