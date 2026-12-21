package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// railsApp signs a session out when a form is sent with a token other than
// its own, as Rails apps that reset the session on a bad
// authenticity_token do (OpenProject, Redmine).
type railsApp struct {
	mu       sync.Mutex
	sessions map[string]bool
	issued   int
	got      []string // the tokens the forms were sent with
}

func (a *railsApp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		a.issued++
		sid := fmt.Sprintf("s%d", a.issued)
		a.sessions[sid] = true
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "welcome")
	})
	page := func(w http.ResponseWriter, sid string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="tok-%s"></head>`+
			`<body><form method="post" action="/submit"><input type="hidden" name="authenticity_token" value="tok-%s"><input name="q"></form></body></html>`, sid, sid)
	}
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		sid, ok := a.session(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, sid)
	})
	mux.HandleFunc("/submit", func(w http.ResponseWriter, r *http.Request) {
		sid, ok := a.session(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_ = r.ParseForm()
		a.mu.Lock()
		a.got = append(a.got, r.PostForm.Get("authenticity_token"))
		a.mu.Unlock()
		if r.PostForm.Get("authenticity_token") != "tok-"+sid {
			a.end(sid)
			http.Error(w, "invalid authenticity token", http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprint(w, "saved "+r.PostForm.Get("q"))
	})
	return mux
}

func (a *railsApp) session(r *http.Request) (string, bool) {
	c, err := r.Cookie("sid")
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return c.Value, a.sessions[c.Value]
}

func (a *railsApp) end(sid string) {
	a.mu.Lock()
	delete(a.sessions, sid)
	a.mu.Unlock()
}

// TestSessionGuardFreshTokens: after the session is lost and restored, a
// form collected in the old session is sent with the new session's token,
// and the retry keeps the new session rather than signing it out.
func TestSessionGuardFreshTokens(t *testing.T) {
	t.Parallel()
	app := &railsApp{sessions: map[string]bool{}}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	c, _ := New(DefaultOptions())
	login := func(ctx context.Context) (*Session, error) {
		ex, err := c.Get(ctx, srv.URL+"/login")
		if err != nil {
			return nil, err
		}
		for _, ck := range ex.Response.Cookies() {
			return &Session{Cookie: "sid=" + ck.Value, Secrets: []string{ck.Value}}, nil
		}
		return nil, errors.New("no cookie")
	}
	ctx := context.Background()
	s, err := login(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, CheckURL: srv.URL + "/home", Restore: login})

	// The crawl: the form and its token, in the first session.
	if ex, err := c.Get(ctx, srv.URL+"/home"); err != nil || ex.Response.StatusCode != 200 {
		t.Fatalf("home: %v", err)
	}
	post := func(q string) *Exchange {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/submit", strings.NewReader("authenticity_token=tok-s1&q="+q))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ex, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return ex
	}
	if ex := post("a"); ex.Response.StatusCode != 200 {
		t.Fatalf("first post: %d", ex.Response.StatusCode)
	}

	// The session ends (it expired, or another check signed it out).
	app.end("s1")
	for _, q := range []string{"b", "c", "d"} {
		if ex := post(q); ex.Response.StatusCode != 200 || string(ex.Body) != "saved "+q {
			t.Errorf("post %s after the session ended: %d %s", q, ex.Response.StatusCode, ex.Body)
		}
	}
	st, _ := c.SessionStats()
	if st.Restored != 1 || st.Failed {
		t.Errorf("stats: %+v (want one sign-in again)", st)
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if want := "tok-s1 tok-s2 tok-s2 tok-s2"; strings.Join(app.got, " ") != want {
		t.Errorf("tokens sent: %v, want %s", app.got, want)
	}
}

func TestFormTokensRefresh(t *testing.T) {
	t.Parallel()
	var ft formTokens
	ft.learn([]byte(`<input type="hidden" name="csrfmiddlewaretoken" value="old">`), 0)
	form := "application/x-www-form-urlencoded; charset=utf-8"
	// Still the session that served it.
	if got := ft.refresh([]byte("csrfmiddlewaretoken=old"), form); string(got) != "csrfmiddlewaretoken=old" {
		t.Errorf("same session: %s", got)
	}
	ft.newSession(1)
	// No token of the new session known yet: sent as it was.
	if got := ft.refresh([]byte("csrfmiddlewaretoken=old"), form); string(got) != "csrfmiddlewaretoken=old" {
		t.Errorf("nothing learned yet: %s", got)
	}
	ft.learn([]byte(`<input type="hidden" name="csrfmiddlewaretoken" value="stale-page">`), 0) // a response from before
	ft.learn([]byte(`<input value="new" name="csrfmiddlewaretoken" type="hidden">`), 1)
	for _, tt := range []struct{ body, ctype, want string }{
		{"q=%27x%27&csrfmiddlewaretoken=old&z=1", form, "q=%27x%27&csrfmiddlewaretoken=new&z=1"},
		// A token never served (a check's own), or from this session: kept.
		{"csrfmiddlewaretoken=forged&q=1", form, "csrfmiddlewaretoken=forged&q=1"},
		{"csrfmiddlewaretoken=new&q=1", form, "csrfmiddlewaretoken=new&q=1"},
		// Not a form: JSON is left alone.
		{`{"csrfmiddlewaretoken":"old"}`, "application/json", `{"csrfmiddlewaretoken":"old"}`},
	} {
		if got := ft.refresh([]byte(tt.body), tt.ctype); string(got) != tt.want {
			t.Errorf("%s: got %s, want %s", tt.body, got, tt.want)
		}
	}
}

// TestSessionGuardSignInForm: signing in again sends a form with a token
// while the guard is busy restoring: it doesn't wait on itself.
func TestSessionGuardSignInForm(t *testing.T) {
	t.Parallel()
	app := &railsApp{sessions: map[string]bool{}}
	mux := http.NewServeMux()
	mux.Handle("/", app.handler())
	mux.HandleFunc("/signin", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		app.mu.Lock()
		app.issued++
		sid := fmt.Sprintf("s%d", app.issued)
		app.sessions[sid] = true
		app.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "welcome")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := New(DefaultOptions())
	login := func(ctx context.Context) (*Session, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/signin", strings.NewReader("authenticity_token=tok-s1&user=a"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ex, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		for _, ck := range ex.Response.Cookies() {
			return &Session{Cookie: "sid=" + ck.Value}, nil
		}
		return nil, errors.New("no cookie")
	}
	ctx := context.Background()
	s, _ := login(ctx)
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, CheckURL: srv.URL + "/home", Restore: login})
	if _, err := c.Get(ctx, srv.URL+"/home"); err != nil {
		t.Fatal(err)
	}
	app.end("s1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		if ex, err := c.Get(ctx, srv.URL+"/home"); err != nil || ex.Response.StatusCode != 200 {
			t.Errorf("home after the session ended: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("signing in again with a form deadlocked")
	}
}
