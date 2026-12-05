package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
)

// sessionApp issues a session at /login that expires after `life`
// requests; /p/* need it (redirecting to /login without it); /admin
// always redirects (the user may not see it); /logout clears the cookie.
type sessionApp struct {
	mu       sync.Mutex
	life     int
	sessions map[string]int
	issued   int
}

func (a *sessionApp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		a.issued++
		tok := fmt.Sprintf("s%d", a.issued)
		a.sessions[tok] = a.life
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: tok, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "welcome")
	})
	mux.HandleFunc("/p/", func(w http.ResponseWriter, r *http.Request) {
		if !a.use(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, "secret page")
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) })
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil {
			a.mu.Lock()
			delete(a.sessions, c.Value)
			a.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "bye")
	})
	return mux
}

func (a *sessionApp) use(r *http.Request) bool {
	c, err := r.Cookie("sid")
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	left, ok := a.sessions[c.Value]
	if !ok || left <= 0 {
		delete(a.sessions, c.Value)
		return false
	}
	a.sessions[c.Value] = left - 1
	return true
}

func signedIn(t *testing.T, life int) (*Client, *httptest.Server, func(context.Context) (*Session, error)) {
	t.Helper()
	app := &sessionApp{life: life, sessions: map[string]int{}}
	srv := httptest.NewServer(app.handler())
	t.Cleanup(srv.Close)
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
	s, err := login(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(s)
	return c, srv, login
}

func TestSessionGuardRestores(t *testing.T) {
	c, srv, login := signedIn(t, 5)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, Restore: login})
	ctx := context.Background()
	// Expires every 5 requests; each path is first requested signed in.
	for i := range 30 {
		ex, err := c.Get(ctx, fmt.Sprintf("%s/p/%d", srv.URL, i%3))
		if err != nil || ex.Response.StatusCode != 200 {
			t.Fatalf("request %d: %v %v", i, err, ex.Response.StatusCode)
		}
	}
	st, _ := c.SessionStats()
	if st.Restored < 5 || st.Failed {
		t.Errorf("stats: %+v", st)
	}

	// A page the session never reached is not a lost session.
	before, _ := c.SessionStats()
	if ex, _ := c.Get(ctx, srv.URL+"/admin"); ex.Response.StatusCode != 302 {
		t.Errorf("/admin: %d", ex.Response.StatusCode)
	}
	if after, _ := c.SessionStats(); after.Lost != before.Lost {
		t.Errorf("/admin counted as a lost session: %+v", after)
	}

	// Clearing the session cookie (a sign-out link) is a lost session.
	if _, err := c.Get(ctx, srv.URL+"/logout"); err != nil {
		t.Fatal(err)
	}
	if after, _ := c.SessionStats(); after.Restored != before.Restored+1 {
		t.Errorf("sign-out not restored: %+v", after)
	}
	if ex, _ := c.Get(ctx, srv.URL+"/p/1"); ex.Response.StatusCode != 200 {
		t.Errorf("after sign-out: %d", ex.Response.StatusCode)
	}
}

func TestSessionGuardCheckURLAndFailure(t *testing.T) {
	c, srv, login := signedIn(t, 3)
	calls := 0
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CheckURL: srv.URL + "/p/check", LoggedIn: regexp.MustCompile("secret"),
		Restore: func(ctx context.Context) (*Session, error) {
			calls++
			if calls > 1 {
				return nil, errors.New("the account is locked")
			}
			return login(ctx)
		}})
	ctx := context.Background()
	for i := range 12 {
		_, _ = c.Get(ctx, fmt.Sprintf("%s/p/%d", srv.URL, i%2))
	}
	st, _ := c.SessionStats()
	if st.Restored != 1 || !st.Failed || st.Err != "the sign-in failed: the account is locked" || st.FailedAt == "" {
		t.Errorf("stats: %+v", st)
	}
}
