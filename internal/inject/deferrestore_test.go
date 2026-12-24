package inject

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestDeferRestore: a record is put back once after an input's tests, and
// before then where what's stored could change an answer.
func TestDeferRestore(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var got []string
	about := "mine"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			v := r.FormValue("about")
			got = append(got, v)
			switch v {
			case "refused":
				http.Error(w, "no", http.StatusUnprocessableEntity)
				return
			case "breaks":
				about = v
				http.Error(w, "oops", http.StatusInternalServerError)
				return
			}
			about = v
			http.Redirect(w, r, "/me/profile", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("<p>" + html.EscapeString(about) + "</p>"))
	}))
	defer srv.Close()
	page, _ := url.Parse(srv.URL + "/me/profile/edit")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/me/profile"><textarea name="about">mine</textarea><input name="site" value="x"></form>`))
	pts := FromForm(forms[0], "form@"+page.String())
	for _, tt := range []struct {
		name string
		send []string
		want []string
	}{
		{"one after another", []string{"a", "b", "c"}, []string{"a", "b", "c", "mine"}},
		{"the same again", []string{"a", "a", "b"}, []string{"a", "mine", "a", "b", "mine"}},
		{"its own value", []string{"a", "mine", "b"}, []string{"a", "mine", "mine", "b", "mine"}},
		{"refused", []string{"a", "refused", "a"}, []string{"a", "refused", "mine", "a", "mine"}},
		{"a server error", []string{"a", "breaks", "b"}, []string{"a", "breaks", "mine", "b", "mine"}},
	} {
		c, _ := httpx.New(httpx.DefaultOptions())
		got = nil
		run, cancel := context.WithCancel(t.Context())
		ctx, putBack := c.DeferRestore(run)
		for _, v := range tt.send {
			req, err := pts[0].Build(ctx, v, Replace)
			if err != nil {
				t.Fatal(err)
			}
			ex, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			// The page the edit leads to shows the value tested.
			if v == "c" && string(Landing(ctx, c, ex).Body) != "<p>c</p>" {
				t.Errorf("%s: the page after the edit: %s", tt.name, Landing(ctx, c, ex).Body)
			}
		}
		cancel() // the scan stopped: put back all the same
		putBack()
		putBack()
		if !slices.Equal(got, tt.want) || about != "mine" {
			t.Errorf("%s: sent %q, want %q; left %q", tt.name, got, tt.want, about)
		}
	}
	// Another input of the form, in the same run of tests.
	c, _ := httpx.New(httpx.DefaultOptions())
	got = nil
	ctx, putBack := c.DeferRestore(t.Context())
	for _, p := range pts[:2] {
		req, _ := p.Build(ctx, "z", Replace)
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	putBack()
	if want := []string{"z", "mine", "mine", "mine"}; !slices.Equal(got, want) {
		t.Errorf("two inputs: sent %q, want %q", got, want)
	}
}

// TestRestorePastBudget: an endpoint whose creation budget is spent still
// has its record put back.
func TestRestorePastBudget(t *testing.T) {
	t.Parallel()
	about, n := "mine", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		about = r.FormValue("about")
		n++
		http.Redirect(w, r, "/log/"+strconv.Itoa(n), http.StatusFound) // each looks like a new record
	}))
	defer srv.Close()
	page, _ := url.Parse(srv.URL + "/me/profile/edit")
	_, forms := htmlx.Parse(page, []byte(`<form method="post" action="/me/profile"><textarea name="about">mine</textarea></form>`))
	opts := httpx.DefaultOptions()
	opts.CreationBudget = 3
	c, _ := httpx.New(opts)
	ctx, putBack := c.DeferRestore(httpx.WithCheck(t.Context(), "inject.test"))
	held := false
	for i := range 6 {
		req, err := FromForm(forms[0], "form@"+page.String())[0].Build(ctx, "v"+strconv.Itoa(i), Replace)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Do(req)
		held = held || errors.Is(err, httpx.ErrCreationBudget)
	}
	putBack()
	if !held || about != "mine" || len(c.Unrestored()) != 0 {
		t.Errorf("held %v, left %q, not put back %v", held, about, c.Unrestored())
	}
}
