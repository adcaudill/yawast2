package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestTrace: each request is a line naming its check and the input it
// tests; a request held back is a line too, with why; the session's
// secrets are redacted; and each check's requests sent are counted.
func TestTrace(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	var buf bytes.Buffer
	c, err := New(Options{Trace: &buf, Harmful: func(_ string, u *url.URL) bool { return strings.Contains(u.Path, "delete") }})
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Cookie: "sid=s3cret-session", Secrets: []string{"s3cret-session"}})
	ctx := WithPoint(WithCheck(context.Background(), "inject.sqli"), "query:id")
	if _, err := c.Get(ctx, srv.URL+"/item?id=1&leak=s3cret-session"); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Get(WithCheck(context.Background(), "discovery.crawl"), srv.URL+"/items/5/delete")
	var lines []TraceEntry
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var e TraceEntry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		lines = append(lines, e)
	}
	if len(lines) != 2 {
		t.Fatalf("lines: %+v", lines)
	}
	if e := lines[0]; e.Check != "inject.sqli" || e.Point != "query:id" || e.Status != 204 || strings.Contains(e.URL, "s3cret") ||
		!strings.Contains(e.URL, "[redacted]") {
		t.Errorf("sent: %+v", e)
	}
	if e := lines[1]; e.Check != "discovery.crawl" || e.Held != "looks destructive" || e.Status != 0 {
		t.Errorf("held: %+v", e)
	}
	if n := c.CheckRequests(); n["inject.sqli"] != 1 || n["discovery.crawl"] != 0 {
		t.Errorf("counts: %v", n)
	}
}

// TestCreationBudget: an endpoint that answers 201, or a new ID, made a
// record each time; at the budget its writes aren't sent, the other
// endpoints' and its reads are, and a search answering with the same IDs
// isn't capped. IDs in the path are one endpoint.
func TestCreationBudget(t *testing.T) {
	t.Parallel()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/search":
			fmt.Fprint(w, `{"items":[{"id":"r1"}]}`)
		case strings.HasSuffix(r.URL.Path, "/assets"):
			fmt.Fprint(w, `{"name":"x","fileName":"x.txt"}`)
		case r.URL.Path == "/alice/repo/labels/new":
			http.Redirect(w, r, "/alice/repo/labels", http.StatusSeeOther)
		case r.URL.Path == "/alice/repo/wiki":
			n++
			http.Redirect(w, r, fmt.Sprintf("/alice/repo/wiki/page-%c", 'a'+rune(n%26)), http.StatusSeeOther)
		case r.URL.Path == "/wp-comments-post.php":
			n++
			http.Redirect(w, r, fmt.Sprintf("/?p=4#comment-%d", n), http.StatusFound)
		case r.URL.Path == "/projects/handbook/issue_categories":
			http.Redirect(w, r, "/projects/handbook/settings/categories", http.StatusFound)
		case r.URL.Path == "/login":
			http.Redirect(w, r, "/login", http.StatusFound)
		case r.URL.Path == "/projects/handbook/news", r.URL.Path == "/my/account":
			// Redmine: a news item added, back to the list; an account saved,
			// back to itself.
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		case r.URL.Path == "/alice/repo/labels/search":
			http.Redirect(w, r, "/alice/repo/labels?q=x", http.StatusSeeOther)
		case r.URL.Path == "/dcim/sites/add/":
			n++
			http.Redirect(w, r, fmt.Sprintf("/dcim/sites/%d/", n), http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/edit"):
			n++
			fmt.Fprintf(w, `<html><script>var cfg = {"id": "page-%d"};</script><p>Errors</p></html>`, n)
		case strings.HasSuffix(r.URL.Path, "/labels"):
			n++
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":"label-%d","name":"x"}`, n)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer srv.Close()
	c, err := New(Options{CreationBudget: 3})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	post := func(path string) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, strings.NewReader("{}"))
		_, err := c.Do(req)
		return err
	}
	for i := range 3 {
		if err := post(fmt.Sprintf("/api/lists/%d/items", i+10)); err != nil {
			t.Fatal(err)
		}
	}
	if err := post("/api/lists/99/items"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("past the budget: %v", err)
	}
	if _, err := c.Get(ctx, srv.URL+"/api/lists/99/items"); err != nil {
		t.Errorf("a read: %v", err)
	}
	for range 4 {
		if err := post("/api/labels"); err != nil {
			t.Errorf("labels, within its budget: %v", err)
			break
		}
	}
	if err := post("/api/labels"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("labels past the budget (new IDs): %v", err)
	}
	// Gitea's new label: back to the list, no ID; each counts.
	for range 3 {
		if err := post("/alice/repo/labels/new"); err != nil {
			t.Fatalf("new labels, within the budget: %v", err)
		}
	}
	if err := post("/alice/repo/labels/new"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("new labels past the budget (redirects to the list): %v", err)
	}
	// Gitea's new wiki page: to the page, by its title.
	for range 3 {
		if err := post("/alice/repo/wiki"); err != nil {
			t.Fatalf("wiki pages, within the budget: %v", err)
		}
	}
	if err := post("/alice/repo/wiki"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("wiki pages past the budget (redirects to new pages): %v", err)
	}
	for range 10 {
		if err := post("/alice/repo/labels/search"); err != nil {
			t.Fatalf("a redirecting search was capped: %v", err)
		}
		if err := post("/api/search"); err != nil {
			t.Fatalf("a search was capped: %v", err)
		}
		if err := post("/dcim/sites/1/edit"); err != nil {
			t.Fatalf("an edit form answered again was capped: %v", err)
		}
	}
	// Uploads, answered 200 with no ID, are records too.
	for i := range 4 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/recipes/soup/assets", strings.NewReader("--b\r\n"))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		if _, err := c.Do(req); (i < 3) != (err == nil) {
			t.Errorf("upload %d: %v", i, err)
		}
	}
	// A form's redirect to each record it made.
	for i := range 4 {
		if err := post("/dcim/sites/add/"); (i < 3) != (err == nil) {
			t.Errorf("site %d: %v", i, err)
		}
	}
	if spent, held := c.CreationBudget(); len(spent) != 6 || held != 6 {
		t.Errorf("spent %v, held %d", spent, held)
	}
	// A collection's create, back to its list: each is a record, when it's
	// an injection payload.
	postPoint := func(path string) error {
		req, _ := http.NewRequestWithContext(WithPoint(ctx, "body-form:news[title]"), http.MethodPost, srv.URL+path, strings.NewReader("{}"))
		_, err := c.Do(req)
		return err
	}
	for range 3 {
		if err := postPoint("/projects/handbook/news"); err != nil {
			t.Fatalf("news, within its budget: %v", err)
		}
	}
	if err := postPoint("/projects/handbook/news"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("news past the budget: %v", err)
	}
	// A category made, to the project's settings: each one, too.
	for range 3 {
		if err := postPoint("/projects/handbook/issue_categories"); err != nil {
			t.Fatalf("categories, within the budget: %v", err)
		}
	}
	if err := postPoint("/projects/handbook/issue_categories"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("categories past the budget: %v", err)
	}
	// A search posted, sent on to its results: never counted.
	for range 5 {
		if err := postPoint("/alice/repo/labels/search"); err != nil {
			t.Fatalf("the search: %v", err)
		}
	}
	// A comment, its ID in the fragment: each counted.
	for range 3 {
		if err := post("/wp-comments-post.php"); err != nil {
			t.Fatalf("comments, within the budget: %v", err)
		}
	}
	if err := post("/wp-comments-post.php"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("comments past the budget: %v", err)
	}
	// A sign-in tried again, back to itself: never counted.
	for range 5 {
		if err := postPoint("/login"); err != nil {
			t.Fatalf("the sign-in: %v", err)
		}
	}
	// An edit form back to itself (it carries its restore): never counted.
	for range 5 {
		req, _ := http.NewRequestWithContext(WithRestore(ctx, func(context.Context) (*http.Request, error) { return nil, errors.New("none") }),
			http.MethodPost, srv.URL+"/my/account", strings.NewReader("a=b"))
		if _, err := c.Do(req); err != nil {
			t.Fatalf("the account's form: %v", err)
		}
	}
}

// TestTermBudget: each new value in a tags field makes a term (Kimai's
// timesheet form, refused or not): 3 new values pass at a budget of 3, the
// fourth is held; a request with the field's value seen before, or a
// payload in another field, isn't.
func TestTermBudget(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "form, with errors") }))
	defer srv.Close()
	c, err := New(Options{CreationBudget: 3})
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) error {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/en/timesheet/create", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, err := c.Do(req)
		return err
	}
	for i := range 3 {
		if err := post(fmt.Sprintf("timesheet_edit_form%%5Btags%%5D%%5B%%5D=yw%d&timesheet_edit_form%%5Bdescription%%5D=x", i)); err != nil {
			t.Fatalf("tag %d: %v", i, err)
		}
	}
	if err := post("timesheet_edit_form%5Btags%5D%5B%5D=yw9"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("a fourth new tag: %v", err)
	}
	if err := post("timesheet_edit_form%5Btags%5D%5B%5D=yw1&timesheet_edit_form%5Bdescription%5D=payload'"); err != nil {
		t.Errorf("a tag seen before, a payload elsewhere: %v", err)
	}
	if err := post("timesheet_edit_form%5Bdescription%5D=another'"); err != nil {
		t.Errorf("no tag: %v", err)
	}
}
