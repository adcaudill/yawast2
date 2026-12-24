package storing

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestSubmitMoved: a post's address is made of its title: once a marker is
// in it, its form is at the new address, where the next submission, and the
// one that puts the title back, are sent.
func TestSubmitMoved(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	slug, title := "first-post", "First post"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/posts/"+slug+"/edit":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<form method="post" action="/posts/%s"><input name="title" value="%s"><button>Save</button></form>`, slug, title)
		case r.Method == http.MethodPost && r.URL.Path == "/posts/"+slug:
			title = r.FormValue("title")
			slug = strings.ReplaceAll(strings.ToLower(title), " ", "-")
			http.Redirect(w, r, "/posts/"+slug, http.StatusFound)
		case r.URL.Path == "/posts/"+slug:
			fmt.Fprint(w, title)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(srv.URL + "/")
	st := New(&engine.Env{Target: target, HTTP: client, KB: engine.NewKB(), Log: slog.New(slog.DiscardHandler)})
	page, _ := url.Parse(srv.URL + "/posts/first-post/edit")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/posts/first-post"><input name="title" value="First post"></form>`))
	sub := &Submission{Kind: "form", Method: http.MethodPost, Action: forms[0].Action, Page: page, Points: inject.FromForm(forms[0], "form@"+page.String())}
	for _, v := range []string{"ywone", "ywtwo", "First post"} {
		if ex, _ := st.Submit(t.Context(), sub, map[string]string{"title": v}); ex == nil || title != v {
			t.Fatalf("submitting %q: the title is %q", v, title)
		}
	}
	if slug != "first-post" {
		t.Errorf("left at %q", slug)
	}
}
