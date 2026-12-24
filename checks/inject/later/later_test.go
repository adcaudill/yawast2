package later_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	checksauth "github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/later"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// app stores what a customer sends, and shows it somewhere else: to an
// administrator, through a script, or once it's approved.
type app struct {
	mu       sync.Mutex
	entries  map[string][]string
	approved map[string]int // how many of each are shown
	bio      string
}

func (a *app) list(kind string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.entries[kind]...)
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	who := func(r *http.Request) string {
		if c, err := r.Cookie("uid"); err == nil {
			return c.Value
		}
		return ""
	}
	member := func(h func(w http.ResponseWriter, r *http.Request)) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if who(r) == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	admin := func(h func(w http.ResponseWriter, r *http.Request)) func(http.ResponseWriter, *http.Request) {
		return member(func(w http.ResponseWriter, r *http.Request) {
			if who(r) != "root" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h(w, r)
		})
	}
	mux.HandleFunc("/{$}", member(func(w http.ResponseWriter, r *http.Request) {
		links := `<a href="/contact">c</a><a href="/report">r</a><a href="/company">co</a><a href="/review">rv</a>` +
			`<a href="/reviews">rs</a><a href="/chat">ch</a><a href="/notes">n</a><a href="/bio">b</a>`
		if who(r) == "root" {
			links += `<a href="/admin/queue">queue</a><a href="/admin/reports">reports</a><a href="/admin/billing">billing</a>`
		}
		page(w, links)
	}))
	// Each is sent from its own page, and only acknowledged there.
	for _, f := range [][2]string{{"contact", "message"}, {"report", "text"}, {"company", "company"}, {"review", "review"}} {
		mux.HandleFunc("/"+f[0], member(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				a.mu.Lock()
				a.entries[f[0]] = append(a.entries[f[0]], r.FormValue(f[1]))
				a.mu.Unlock()
				page(w, "Thank you.")
				return
			}
			page(w, `<form method="post"><textarea name="`+f[1]+`"></textarea><button>Send</button></form>`)
		}))
	}
	mux.HandleFunc("/admin/queue", admin(func(w http.ResponseWriter, _ *http.Request) {
		page(w, "<ul><li>"+strings.Join(a.list("contact"), "</li><li>")+"</li></ul>")
	}))
	mux.HandleFunc("/admin/reports", admin(func(w http.ResponseWriter, _ *http.Request) {
		page(w, "<p>"+html.EscapeString(strings.Join(a.list("report"), " | "))+"</p>")
	}))
	// The company's name, put in SQL by the administrator's report.
	mux.HandleFunc("/admin/billing", admin(func(w http.ResponseWriter, _ *http.Request) {
		for _, c := range a.list("company") {
			if i := strings.IndexByte(c, '\''); i >= 0 {
				w.WriteHeader(http.StatusInternalServerError)
				page(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "+
					"for the right syntax to use near &#39;"+html.EscapeString(c[i+1:])+"&#39; at line 1")
				return
			}
		}
		page(w, "<h1>Billing</h1>")
	}))
	mux.HandleFunc("/reviews", member(func(w http.ResponseWriter, _ *http.Request) {
		rs := a.list("review")
		a.mu.Lock()
		n := a.approved["review"]
		a.mu.Unlock()
		page(w, "<h1>Reviews</h1>"+strings.Join(rs[:min(n, len(rs))], "<br>"))
	}))
	// Drawn by a script, as markup or as text.
	for p, prop := range map[string]string{"chat": "innerHTML", "notes": "textContent"} {
		mux.HandleFunc("/"+p, member(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				a.mu.Lock()
				a.entries[p] = append(a.entries[p], r.FormValue("body"))
				a.mu.Unlock()
			}
			page(w, `<form method="post"><textarea name="body"></textarea><button>Send</button></form><div id="list"></div><script>
fetch("/api/`+p+`").then(r => r.json()).then(all => all.forEach(t => {
  const d = document.createElement("div"); d.`+prop+` = t; document.getElementById("list").append(d);
}));</script>`)
		}))
		mux.HandleFunc("/api/"+p, member(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(append([]string{}, a.list(p)...))
		}))
	}
	// One record, edited: put back.
	mux.HandleFunc("/bio", member(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Method == http.MethodPost {
			a.bio = r.FormValue("bio")
		}
		page(w, `<form method="post"><input name="bio" value="`+html.EscapeString(a.bio)+`"><button>Save</button></form>`)
	}))
	return mux
}

// approve lets the reviews through, after the checks that store them and
// before the site is looked at again (which waits for inject.redos).
type approve struct{ a *app }

func (approve) Meta() engine.Meta {
	return engine.Meta{ID: "inject.redos", Name: "approve", Description: "test fixture", Phase: engine.PhaseLoad}
}

func (c approve) Run(context.Context, *engine.Env) error {
	c.a.mu.Lock()
	defer c.a.mu.Unlock()
	c.a.approved["review"] = len(c.a.entries["review"])
	return nil
}

func cookie(name, role string) *auth.Account {
	s := auth.NewSecret("uid=" + name)
	return &auth.Account{Name: name, Role: role, Cookie: &s}
}

func scan(t *testing.T, a *app, settings engine.Settings, checks ...engine.Check) (string, *finding.Report) {
	t.Helper()
	srv := httptest.NewServer(a.handler())
	t.Cleanup(srv.Close)
	checks = append([]engine.Check{recon.Root{}, checksauth.Login{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}}, checks...)
	return srv.URL, enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, settings, checks...)
}

func newApp() *app {
	return &app{entries: map[string][]string{}, approved: map[string]int{}, bio: "I like boats"}
}

// TestStoredElsewhere: a customer's message shown only to an administrator,
// a company name an administrator's report puts in SQL, and a review shown
// once it's approved are found; a message the administrator is shown
// encoded isn't.
func TestStoredElsewhere(t *testing.T) {
	t.Parallel()
	a := newApp()
	url, rep := scan(t, a, engine.Settings{Render: "never", Auth: auth.Accounts(cookie("carol", "user"), cookie("root", "admin"))},
		sqli.SecondOrder{}, xss.Stored{}, approve{a}, later.Stored{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+strings.TrimPrefix(f.Location.URL, url)] = f.Evidence.Data
	}
	if d := got["inject.xss.stored /contact"]; d["shown_at"] != url+"/admin/queue" || !strings.Contains(d["seen_by"], "root (admin)") {
		t.Errorf("shown to an administrator: %v", d)
	}
	if d := got["inject.sqli.second-order /company"]; !strings.HasSuffix(d["used_at"], "/admin/billing") {
		t.Errorf("used by an administrator's page: %v", d)
	}
	if d := got["inject.xss.stored /review"]; d["shown_at"] != url+"/reviews" || d["shown_when"] == "" {
		t.Errorf("shown once approved: %v", d)
	}
	for k := range got {
		if strings.HasSuffix(k, " /report") {
			t.Errorf("unexpected: %s %v", k, got[k])
		}
	}
}

// TestStoredMapShared: both checks use one map: its markers are submitted
// through each form once, and an edited record is put back.
func TestStoredMapShared(t *testing.T) {
	t.Parallel()
	a := newApp()
	_, _ = scan(t, a, engine.Settings{Render: "never", Auth: auth.Accounts(cookie("carol", "user"))}, sqli.SecondOrder{}, later.Stored{})
	if a.bio != "I like boats" {
		t.Errorf("the edited record holds %q", a.bio)
	}
	b := newApp()
	_, _ = scan(t, b, engine.Settings{Render: "never", Auth: auth.Accounts(cookie("carol", "user"))}, sqli.SecondOrder{}, xss.Stored{})
	plain := 0
	for _, v := range b.list("contact") {
		if len(v) == 12 && !strings.ContainsAny(v, `'"<>`) {
			plain++
		}
	}
	if plain != 1 {
		t.Errorf("%d plain markers through one form, want the map's one: %q", plain, b.list("contact"))
	}
}

// TestStoredDrawn: a message the page's script draws as markup is found,
// one it draws as text isn't.
func TestStoredDrawn(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	if browser.Find("") == "" {
		t.Skip("no browser")
	}
	t.Parallel()
	url, rep := scan(t, newApp(), engine.Settings{Auth: auth.Accounts(cookie("carol", "user"))}, xss.Stored{})
	got := map[string]map[string]string{}
	for _, f := range enginetest.Find(rep, "inject.xss.stored") {
		got[strings.TrimPrefix(f.Location.URL, url)] = f.Evidence.Data
	}
	if d := got["/chat"]; d["drawn_by"] == "" || d["shown_at"] != url+"/chat" {
		t.Errorf("drawn by a script: %v", d)
	}
	if len(got) != 1 {
		t.Errorf("findings: %v", got)
	}
}
