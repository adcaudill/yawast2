package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// crossRun is the comparison alone, with the second account's session
// given (CrossAccount signs it in through the browser).
type crossRun struct{ session *httpx.Session }

func (crossRun) Meta() engine.Meta { return CrossAccount{}.Meta() }

func (c crossRun) Run(ctx context.Context, env *engine.Env) error {
	owner := &crossSide{acct: auth.FormLogin("alice", "", ""), pages: facts.SortedPages(env.KB)}
	reader := &crossSide{acct: auth.FormLogin("bob", "", ""), session: c.session}
	hits := &crossHits{}
	crossCheck(ctx, env, owner, reader, nil, hits)
	hits.emit(env)
	return nil
}

// TestCrossAccount: an order page any signed-in account is served (its
// list links each account's own) is reported; an invoice page that checks
// its owner, and a page both accounts are shown, aren't.
func TestCrossAccount(t *testing.T) {
	t.Parallel()
	owner := map[string]string{"101": "alice", "202": "bob"}
	invoices := map[string]string{"5": "alice", "9": "bob"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]string{"A": "alice", "B": "bob"}[sidCookie(r)]
		if user == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page := func(body string) {
			fmt.Fprint(w, "<html><body><nav>Signed in as "+user+"</nav>"+body+"</body></html>")
		}
		switch p := r.URL.Path; {
		case p == "/orders":
			var links string
			for id, o := range owner {
				if o == user {
					links += `<a href="/orders/` + id + `">Order ` + id + `</a>`
				}
			}
			// A page both may see, linked as each last paged it.
			boards := map[string]string{"alice": "/boards?page=1&per_page=20", "bob": "/boards"}[user]
			page(links + ` <a href="/shared/handbook">Handbook</a> <a href="` + boards + `">Boards</a>`)
		case strings.HasPrefix(p, "/orders/"):
			id := strings.TrimPrefix(p, "/orders/")
			page("<h1>Order " + id + "</h1><p>Ship to 12 Example Street</p>")
		case p == "/invoices":
			var links string
			for id, o := range invoices {
				if o == user {
					links += `<a href="/invoices/` + id + `">Invoice ` + id + `</a>`
				}
			}
			page(links)
		case strings.HasPrefix(p, "/invoices/"):
			id := strings.TrimPrefix(p, "/invoices/")
			if invoices[id] != user {
				http.NotFound(w, r)
				return
			}
			page("<h1>Invoice " + id + "</h1>")
		case p == "/boards":
			page("<h1>Boards</h1><p>Sprint board</p>")
		case p == "/shared/handbook":
			page("<h1>Handbook</h1>")
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signedInAs{&httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}},
		fetchPages{[]string{"/orders", "/invoices"}}, crossRun{session: &httpx.Session{Cookie: "sid=B", Secrets: []string{"B"}}})
	var got []string
	for _, f := range enginetest.Find(rep, ruleIDOR) {
		got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL))
	}
	if len(got) != 1 || got[0] != "/orders/101" {
		t.Errorf("findings: %v", got)
	}
}

func sidCookie(r *http.Request) string {
	if c, err := r.Cookie("sid"); err == nil {
		return c.Value
	}
	return ""
}

// signedInAs sets the scan's session, as auth.login does.
type signedInAs struct{ session *httpx.Session }

func (signedInAs) Meta() engine.Meta {
	return engine.Meta{ID: "test.session", Name: "session", Description: "test fixture", Phase: engine.PhaseRecon}
}

func (s signedInAs) Run(_ context.Context, env *engine.Env) error {
	env.HTTP.SetSession(s.session)
	return nil
}

// TestCrossAccountAPI: the web pages check the owner, the API doesn't
// (Kimai's invoices): the ids the site links only for the first account,
// filled into the API's operation on the same kind of record, find it. An
// API for another kind of record isn't tried with them.
func TestCrossAccountAPI(t *testing.T) {
	t.Parallel()
	owner := map[string]string{"101": "alice", "202": "bob"}
	var mu sync.Mutex
	var projectAsked bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]string{"A": "alice", "B": "bob"}[sidCookie(r)]
		if user == "" {
			http.Error(w, `{"code":401}`, http.StatusUnauthorized)
			return
		}
		switch p := r.URL.Path; {
		case p == "/en/orders":
			var links string
			for id, o := range owner {
				if o == user {
					links += `<a href="/en/order/download/` + id + `">Order ` + id + `</a>`
				}
			}
			page := "<html><head><title>Orders</title></head><body><nav>" + user + "</nav><h1>Your orders</h1>\n" +
				"<p>Orders are kept for seven years.</p>\n<p>Download a PDF of any order.</p>\n<footer>Help</footer>\n" + links + "</body></html>"
			fmt.Fprint(w, page)
		case strings.HasPrefix(p, "/en/order/download/"):
			if owner[strings.TrimPrefix(p, "/en/order/download/")] != user {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "PDF")
		case strings.HasPrefix(p, "/api/orders/"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":%s,"customer":"SecretCorp","total":15000}`, strings.TrimPrefix(p, "/api/orders/"))
		case strings.HasPrefix(p, "/api/projects/"):
			mu.Lock()
			projectAsked = true
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":1}`)
		}
	}))
	defer srv.Close()
	api := func(path string) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		return inject.Point{Method: http.MethodGet, URL: u, Location: inject.LocPath, Name: "id", Value: "1", Segment: 3, Source: "openapi@test"}
	}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signedInAs{&httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}},
		enginetest.Seed{Points: []inject.Point{api("/api/orders/1"), api("/api/projects/1")}},
		fetchPages{[]string{"/en/orders"}}, crossRun{session: &httpx.Session{Cookie: "sid=B", Secrets: []string{"B"}}})
	var got []string
	for _, f := range enginetest.Find(rep, ruleIDOR) {
		got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Evidence.Data["shown_as"])
	}
	if len(got) != 1 || got[0] != "/api/orders/101 /en/order/download/101" {
		t.Errorf("findings: %v", got)
	}
	if projectAsked {
		t.Error("an API for another kind of record was tried with the order's id")
	}
}

// crossRunReaderPages is crossRun with the reader's own pages fetched.
type crossRunReaderPages struct {
	session *httpx.Session
	paths   []string
}

func (crossRunReaderPages) Meta() engine.Meta { return CrossAccount{}.Meta() }

func (c crossRunReaderPages) Run(ctx context.Context, env *engine.Env) error {
	owner := &crossSide{acct: auth.FormLogin("alice", "", ""), pages: facts.SortedPages(env.KB)}
	reader := &crossSide{acct: auth.FormLogin("bob", "", ""), session: c.session}
	for _, p := range c.paths {
		if ex, err := env.HTTP.Get(reader.as(ctx), env.Target.String()+strings.TrimPrefix(p, "/")); err == nil {
			reader.pages = append(reader.pages, ex)
		}
	}
	hits := &crossHits{}
	crossCheck(ctx, env, owner, reader, nil, hits)
	hits.emit(env)
	return nil
}

// TestCrossAccountReaderShown: the home page lists what each account last
// viewed (BookStack's "recently viewed"), of books both may read: a book
// on the first account's list and not the second's, but in the second's
// own library, isn't kept from it.
func TestCrossAccountReaderShown(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]string{"A": "alice", "B": "bob"}[sidCookie(r)]
		if user == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page := func(body string) { fmt.Fprint(w, "<html><body><nav>Signed in as "+user+"</nav>"+body+"</body></html>") }
		switch r.URL.Path {
		case "/home":
			recent := map[string]string{"alice": `<a href="/books/handbook">Handbook</a>`, "bob": ""}[user]
			page("<h2>Recently viewed</h2>" + recent + ` <a href="/library">Library</a>`)
		case "/library":
			page(`<a href="/books/handbook">Handbook</a> <a href="/books/guide">Guide</a>`)
		case "/books/handbook", "/books/guide":
			page("<h1>" + r.URL.Path + "</h1>")
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signedInAs{&httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}},
		fetchPages{[]string{"/home"}}, crossRunReaderPages{session: &httpx.Session{Cookie: "sid=B", Secrets: []string{"B"}}, paths: []string{"/home", "/library"}})
	if f := enginetest.Find(rep, ruleIDOR); len(f) != 0 {
		t.Errorf("a book the second account's library shows: %+v", f)
	}
}

// TestCrossAccountProfile: each account's menu links its own profile; a
// profile the other members may see (a name, what they wrote) isn't kept
// from them, one showing the owner's email address is.
func TestCrossAccountProfile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		withEmail bool
		want      int
	}{{"public profile", false, 0}, {"profile with the email", true, 1}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := map[string]string{"A": "alice", "B": "bob"}[sidCookie(r)]
			if user == "" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			page := func(body string) {
				fmt.Fprint(w, "<html><body><nav>Signed in as "+user+"@lab.test</nav>"+body+"</body></html>")
			}
			switch r.URL.Path {
			case "/home":
				page(`<a href="/user/` + user + `">My profile</a>`)
			case "/user/alice":
				extra := ""
				if tt.withEmail {
					extra = "<p>alice@lab.test</p>"
				}
				page("<h1>Alice</h1><p>Wrote 3 pages</p>" + extra)
			}
		}))
		alice := auth.FormLogin("alice@lab.test", "", "")
		run := crossRunAs{owner: alice, session: &httpx.Session{Cookie: "sid=B", Secrets: []string{"B"}}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signedInAs{&httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}},
			fetchPages{[]string{"/home"}}, run)
		if got := len(enginetest.Find(rep, ruleIDOR)); got != tt.want {
			t.Errorf("%s: %d findings, want %d", tt.name, got, tt.want)
		}
		srv.Close()
	}
}

// crossRunAs is crossRun with the owner's account given.
type crossRunAs struct {
	owner   *auth.Account
	session *httpx.Session
}

func (crossRunAs) Meta() engine.Meta { return CrossAccount{}.Meta() }

func (c crossRunAs) Run(ctx context.Context, env *engine.Env) error {
	owner := &crossSide{acct: c.owner, pages: facts.SortedPages(env.KB)}
	reader := &crossSide{acct: auth.FormLogin("bob@lab.test", "", ""), session: c.session}
	hits := &crossHits{}
	crossCheck(ctx, env, owner, reader, nil, hits)
	hits.emit(env)
	return nil
}

// TestCarriesKey: a feed's link with its owner's key signs anyone in as
// the owner; a link with a page number or a short value doesn't.
func TestCarriesKey(t *testing.T) {
	t.Parallel()
	for link, want := range map[string]bool{
		"/issues/2.atom?key=08234417888d6c748eb11c8839c5580239b00aba": true,
		"/api/feed?access_token=eyJhbGciOiJIUzI1NiJ9.e30.abc":         true,
		"/issues?page=2&per_page=25":                                  false,
		"/search?key=abc":                                             false,
		"/issues/2":                                                   false,
	} {
		u, _ := url.Parse("http://x" + link)
		if got := carriesKey(u); got != want {
			t.Errorf("%s: %v, want %v", link, got, want)
		}
	}
}
