package inject

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestEditForm(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://x.test/")
	for _, tt := range []struct {
		name, html string
		want       bool
	}{
		{"settings routed as PATCH (OpenProject)", `<form method="post" action="/my/settings"><input type="hidden" name="_method" value="patch">` +
			`<select name="user[language]"><option value="en" selected>English</option></select></form>`, true},
		{"a profile with its name filled in", `<form method="post" action="/profile"><input name="name" value="Alice"><textarea name="bio"></textarea></form>`, true},
		{"a comment form", `<form method="post" action="/posts/5/comments"><input type="hidden" name="post_id" value="5"><textarea name="body"></textarea></form>`, false},
		{"a create form with defaults", `<form method="post" action="/labels/new"><input name="color" value="#ff0000"><input name="name"></form>`, false},
		{"a search", `<form method="post" action="/search"><input name="q"></form>`, false},
	} {
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if got := editForm(forms[0]); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
}

// TestRestoreEditForm: each payload sent in an edit form is followed by
// the form's own values, so the record ends as it was; a refused payload
// isn't, and a create form's points aren't sent again.
func TestRestoreEditForm(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	stored := map[string]string{"language": "en", "nickname": ""}
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		mu.Lock()
		defer mu.Unlock()
		bodies = append(bodies, r.URL.Path+"?"+string(b))
		if v.Get("language") == "refused" {
			http.Error(w, "invalid", http.StatusUnprocessableEntity)
			return
		}
		if r.URL.Path == "/my/settings" {
			stored["language"], stored["nickname"] = v.Get("language"), v.Get("nickname")
		}
		http.Redirect(w, r, "/my/settings", http.StatusFound)
	}))
	defer srv.Close()
	page, _ := url.Parse(srv.URL + "/my/settings")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/my/settings"><input type="hidden" name="_method" value="patch">`+
		`<select name="language"><option value="en" selected>English</option></select><input name="nickname"></form>`+
		`<form method="post" action="/comments/new"><input name="body" value="hi"></form>`))
	c, _ := httpx.New(httpx.DefaultOptions())
	ctx := context.Background()
	send := func(p Point, payload string) {
		req, err := p.Build(ctx, payload, Replace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	// The language is chosen from a list: not a point. The nickname is.
	var names []string
	for _, p := range FromForm(forms[0], "test") {
		names = append(names, p.Name)
	}
	if strings.Join(names, " ") != "nickname" {
		t.Errorf("points of the settings form: %v", names)
	}
	// The language as a point all the same, for the restore.
	lang := Point{Method: "POST", URL: forms[0].Action, Location: LocForm, Name: "language", Value: "en",
		Body:    url.Values{"_method": {"patch"}, "language": {"en"}, "nickname": {"yawast"}},
		Restore: url.Values{"_method": {"patch"}, "language": {"en"}, "nickname": {""}}}
	send(lang, "en')")
	mu.Lock()
	if stored["language"] != "en" || stored["nickname"] != "" {
		t.Errorf("after a payload: %v (want the form's own values back, the nickname left empty)", stored)
	}
	n := len(bodies)
	mu.Unlock()
	send(lang, "refused")
	mu.Lock()
	if len(bodies) != n+1 {
		t.Errorf("a refused payload was followed by %d requests", len(bodies)-n-1)
	}
	n = len(bodies)
	mu.Unlock()
	send(FromForm(forms[1], "test")[0], "x")
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != n+1 {
		t.Errorf("a create form was sent again: %v", bodies[n:])
	}
	if !strings.HasPrefix(bodies[1], "/my/settings?") || !strings.Contains(bodies[1], "language=en&") {
		t.Errorf("restore request: %s", bodies[1])
	}
}

// wiki is a site whose pages' addresses are made of their names
// (BookStack's): renamed, a page is at its new address, and its old one is
// gone.
type wiki struct {
	mu    sync.Mutex
	pages map[string]string // address: name
	gone  int               // edits sent to an address that's gone
	stuck bool              // renamed pages can't be edited
}

func (w *wiki) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	slug := strings.TrimPrefix(r.URL.Path, "/pages/")
	name := r.FormValue("name")
	if _, ok := w.pages[slug]; !ok || (w.stuck && slug != "lab-page") {
		w.gone++
		http.NotFound(rw, r)
		return
	}
	delete(w.pages, slug)
	to := strings.Trim(strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(name)), "-")
	w.pages[to] = name
	http.Redirect(rw, r, "/pages/"+to, http.StatusFound)
}

// TestRestoreRenamed: a payload in a page's name moves the page. It's put
// back at its new address, so that the next payload still reaches it; the
// new addresses aren't records made, for the creation budget; and a form
// that uploads a file is put back too. Where it can't be, the scan says so.
func TestRestoreRenamed(t *testing.T) {
	for _, enctype := range []string{"", ` enctype="multipart/form-data"`} {
		for _, stuck := range []bool{false, true} {
			w := &wiki{pages: map[string]string{"lab-page": "Lab page"}, stuck: stuck}
			srv := httptest.NewServer(w)
			defer srv.Close()
			page, _ := url.Parse(srv.URL + "/pages/lab-page/edit")
			_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/pages/lab-page"`+enctype+`><input type="hidden" name="_method" value="PUT">`+
				`<input name="name" value="Lab page"><input type="file" name="image"><button>Save</button></form>`))
			opts := httpx.DefaultOptions()
			opts.CreationBudget = 5
			c, _ := httpx.New(opts)
			p := FromForm(forms[0], "form@"+page.String())[0]
			for i := range 12 {
				ctx := httpx.WithCheck(t.Context(), "inject.test")
				req, err := p.Build(ctx, "a payload as long as an id "+strconv.Itoa(i), Replace)
				if i%2 == 1 && enctype == "" { // as the NoSQL checks send it
					req, err = p.Object(ctx, "", "a payload as long as an id "+strconv.Itoa(i), nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Do(req); err != nil {
					t.Fatalf("payload %d%s: %v", i, enctype, err)
				}
			}
			left := c.Unrestored()["inject.test"]
			if stuck {
				if len(left) != 1 || left[0] != "POST /pages/lab-page" {
					t.Errorf("%q: not put back, and not reported: %v", enctype, left)
				}
				continue
			}
			// Each payload's first try to put it back goes to the old address.
			if w.pages["lab-page"] != "Lab page" || len(w.pages) != 1 || w.gone != 12 || len(left) != 0 {
				t.Errorf("%q: %v, %d requests to a page that's gone (want 12), left %v", enctype, w.pages, w.gone, left)
			}
		}
	}
}
