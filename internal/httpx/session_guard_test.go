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
	"time"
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
	t.Parallel()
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
	t.Parallel()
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

// TestSessionGuardBearerExpiry: a single-page app's API, signed with a
// bearer token that expires (Directus's): its paths answered the browser,
// never this client, before the token expired, so a 401 anywhere is
// checked at CheckURL, and the session restored, as often as it expires.
func TestSessionGuardBearerExpiry(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	token, uses := "", 0
	issue := func() string {
		mu.Lock()
		defer mu.Unlock()
		token, uses = fmt.Sprintf("tok-%d", time.Now().UnixNano()), 0
		return token
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ok := r.Header.Get("Authorization") == "Bearer "+token && uses < 4
		uses++
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	session := func() *Session { return &Session{Headers: http.Header{"Authorization": {"Bearer " + issue()}}} }
	c.SetSession(session())
	c.SetSessionGuard(&SessionGuard{LoginPath: "/admin/login", CheckURL: srv.URL + "/users/me",
		Restore: func(context.Context) (*Session, error) { return session(), nil }})
	ctx := context.Background()
	for i := range 12 {
		// Each path new to this client.
		ex, err := c.Get(ctx, fmt.Sprintf("%s/items/a%d?sort[]=title", srv.URL, i))
		if err != nil || ex.Response.StatusCode != 200 {
			t.Fatalf("request %d: %v %d", i, err, ex.Response.StatusCode)
		}
	}
	if st, _ := c.SessionStats(); st.Restored < 2 || st.Failed {
		t.Errorf("stats: %+v", st)
	}
}

// TestSessionBearerReplacesCaptured: a request carrying a bearer token
// captured from the app's browser earlier gets the session's current one;
// another scheme (an API key) is kept.
func TestSessionBearerReplacesCaptured(t *testing.T) {
	t.Parallel()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Headers: http.Header{"Authorization": {"Bearer fresh"}}})
	for _, h := range []string{"Bearer captured-long-ago", "ApiKey k-123", ""} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		if _, err := c.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(got) != "[Bearer fresh ApiKey k-123 Bearer fresh]" {
		t.Errorf("sent %q", got)
	}
}

// TestSessionCookieRenewed: a response that clears the session cookie and
// sets it again (nopCommerce's renewal) isn't a sign-out.
func TestSessionCookieRenewed(t *testing.T) {
	t.Parallel()
	c, srv, login := signedIn(t, 1000)
	var checks int
	mux := http.NewServeMux()
	mux.HandleFunc("/renew", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "sid=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/")
		w.Header().Add("Set-Cookie", "sid=s1; path=/; httponly")
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, _ *http.Request) { checks++; fmt.Fprint(w, "fine") })
	other := httptest.NewServer(mux)
	defer other.Close()
	_ = srv
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, CheckURL: other.URL + "/check", Restore: login})
	for range 5 {
		if _, err := c.Get(context.Background(), other.URL+"/renew"); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := c.SessionStats(); st.Lost != 0 || checks != 0 {
		t.Errorf("a renewed cookie taken for a sign-out: %+v, %d checks", st, checks)
	}
}

// A session with RenewAt is replaced before the next request once that
// time passes; a failed renewal keeps the session in hand (it isn't lost)
// and isn't tried again at once.
func TestSessionGuardRenews(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fail := false
	issue := func() *Session {
		n++
		return &Session{Headers: http.Header{"Authorization": {fmt.Sprintf("Bearer t%d", n)}}, RenewAt: time.Now().Add(-time.Second)}
	}
	c.SetSession(issue()) // already due
	c.SetSessionGuard(&SessionGuard{Restore: func(context.Context) (*Session, error) {
		if fail {
			return nil, errors.New("token endpoint down")
		}
		return issue(), nil
	}})
	get := func() string {
		ex, err := c.Get(context.Background(), srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return string(ex.Body)
	}
	if got := get(); got != "Bearer t2" {
		t.Fatalf("not renewed: %s", got)
	}
	fail = true
	if got := get(); got != "Bearer t2" { // t2 is due too; renewal fails, t2 still goes
		t.Fatalf("after a failed renewal: %s", got)
	}
	fail = false
	if got := get(); got != "Bearer t2" { // not retried within renewRetry
		t.Fatalf("retried at once: %s", got)
	}
	st, _ := c.SessionStats()
	if st.Renewed != 1 || st.Lost != 0 || st.Failed {
		t.Fatalf("stats: %+v", st)
	}
}

// With a check page, a redirect to the sign-in page from a path never seen
// served (the session ended while the crawl was on new pages) is confirmed
// there, and the session restored.
func TestSessionGuardUnseenRedirect(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	valid := map[string]bool{"s1": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		mu.Lock()
		ok := c != nil && valid[c.Value]
		mu.Unlock()
		if r.URL.Path == "/login" {
			fmt.Fprint(w, "sign in")
			return
		}
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, "page "+r.URL.Path)
	}))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Cookie: "sid=s1"})
	restores := 0
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CheckURL: srv.URL + "/account", Restore: func(context.Context) (*Session, error) {
		restores++
		mu.Lock()
		valid["s2"] = true
		mu.Unlock()
		return &Session{Cookie: "sid=s2"}, nil
	}})
	mu.Lock()
	delete(valid, "s1") // the session ends
	mu.Unlock()
	ex, err := c.Get(context.Background(), srv.URL+"/never/seen")
	if err != nil {
		t.Fatal(err)
	}
	if string(ex.Body) != "page /never/seen" || restores != 1 {
		t.Fatalf("restores %d, body %q", restores, ex.Body)
	}
}

// TestSessionGuardKnownPage: a page the client hasn't had answered, which
// the caller knows needs the session, shows the session lost, though it
// was found fine a moment ago.
func TestSessionGuardKnownPage(t *testing.T) {
	t.Parallel()
	c, srv, login := signedIn(t, 2)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, CheckURL: srv.URL + "/p/check", Restore: login})
	ctx := context.Background()
	// Suspected and found fine, which is remembered; then used up.
	if ex, err := c.Get(ctx, srv.URL+"/admin"); err != nil || ex.Response.StatusCode != 302 {
		t.Fatalf("/admin: %v %v", ex, err)
	}
	if ex, err := c.Get(ctx, srv.URL+"/p/1"); err != nil || ex.Response.StatusCode != 200 {
		t.Fatalf("/p/1: %v %v", ex, err)
	}
	if ex, err := c.Get(ctx, srv.URL+"/p/2"); err != nil || ex.Response.StatusCode != 302 {
		t.Fatalf("/p/2, unmarked: %v %v", ex, err)
	}
	if ex, err := c.Get(NeedsSession(ctx), srv.URL+"/p/2"); err != nil || ex.Response.StatusCode != 200 {
		t.Errorf("/p/2: %v %v", ex.Response.StatusCode, err)
	}
	if st, _ := c.SessionStats(); st.Restored != 1 || st.Failed {
		t.Errorf("stats: %+v", st)
	}
}
