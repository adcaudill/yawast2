package inject

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
