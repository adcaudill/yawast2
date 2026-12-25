package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// brokenApp keeps the site parameter in the session, and fails on every
// page of a session whose site isn't there, as OpenEMR does. down fails for
// every session; signedOut counts the pages asked for without one.
type brokenApp struct {
	mu        sync.Mutex
	site      map[string]string
	issued    int
	signedOut int
	down      bool
}

func (a *brokenApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := r.Cookie("sid")
	if err != nil {
		a.signedOut++
		fmt.Fprint(w, "sign in")
		return
	}
	if v := r.URL.Query().Get("site"); v != "" {
		a.site[c.Value] = v
	}
	if a.down || a.site[c.Value] != "default" {
		w.WriteHeader(500)
		return
	}
	fmt.Fprint(w, "page for ", c.Value)
}

func (a *brokenApp) client(t *testing.T) (*Client, string) {
	t.Helper()
	a.site = map[string]string{}
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(context.Context) (*Session, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.issued++
		id := fmt.Sprintf("s%d", a.issued)
		a.site[id] = "default"
		return &Session{Cookie: "sid=" + id}, nil
	}
	s, _ := signIn(context.Background())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{CookieNames: []string{"sid"}, Restore: signIn})
	return c, srv.URL
}

// TestBrokenSession: a value that breaks the session it's sent in is found,
// the scan goes on in a new session, and the parameter's other values are
// sent signed out from then on.
func TestBrokenSession(t *testing.T) {
	t.Parallel()
	a := &brokenApp{}
	c, base := a.client(t)
	get := func(p string) (int, string) {
		ex, err := c.Get(context.Background(), base+p)
		if err != nil {
			t.Fatal(err)
		}
		return ex.Response.StatusCode, string(ex.Body)
	}
	get("/start?site=default")
	pages := []string{"/a", "/b", "/c", "/d", "/e"}
	for _, p := range pages {
		if st, _ := get(p); st != 200 {
			t.Fatalf("%s: %d", p, st)
		}
	}
	get("/b?q=1'")
	get("/c?lang=x&site=yw1")
	get("/d?q=2")
	for range 3 {
		for _, p := range pages {
			get(p)
		}
	}
	st, _ := c.SessionStats()
	if st.Broken != 1 || !slices.Equal(st.BrokenBy, []string{"site"}) || st.Lost != 0 || st.Failed {
		t.Fatalf("%+v", st)
	}
	for _, p := range pages {
		if st, body := get(p); st != 200 || !strings.HasPrefix(body, "page for ") {
			t.Errorf("%s afterwards: %d %s", p, st, body)
		}
	}
	if _, body := get("/c?site=yw2"); body != "sign in" {
		t.Errorf("another value of the parameter went in the session: %s", body)
	}
	if _, body := get("/c?site=default"); body == "sign in" {
		t.Error("the site's own value went signed out")
	}
	if st, _ := c.SessionStats(); st.Broken != 1 {
		t.Errorf("%+v", st)
	}
}

// TestBrokenTarget: pages that fail in a new session too are the target's
// trouble: the session is kept, and it isn't asked about at each of them.
func TestBrokenTarget(t *testing.T) {
	t.Parallel()
	a := &brokenApp{}
	c, base := a.client(t)
	paths := []string{"/a", "/b", "/c", "/d"}
	for _, p := range paths {
		_, _ = c.Get(context.Background(), base+p)
	}
	a.mu.Lock()
	a.down = true
	a.mu.Unlock()
	for range 10 {
		for _, p := range paths {
			_, _ = c.Get(context.Background(), base+p)
		}
	}
	st, _ := c.SessionStats()
	if st.Broken != 0 || a.issued != 2 || c.Session().Cookie != "sid=s1" {
		t.Errorf("%+v, %d sign-ins, session %s", st, a.issued, c.Session().Cookie)
	}
}

// TestBrokenPayloads: payloads that make pages fail, one after another, on
// a session that is well, cost no sign-in.
func TestBrokenPayloads(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	signIns, checks := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "%27") {
			w.WriteHeader(500)
			return
		}
		mu.Lock()
		checks++
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Cookie: "sid=1"})
	c.SetSessionGuard(&SessionGuard{CookieNames: []string{"sid"}, Restore: func(context.Context) (*Session, error) { signIns++; return &Session{Cookie: "sid=2"}, nil }})
	for _, p := range []string{"/a?q=1", "/b?q=1", "/c?q=1"} {
		_, _ = c.Get(context.Background(), srv.URL+p)
	}
	for i := range 60 {
		_, _ = c.Get(context.Background(), srv.URL+"/"+string(rune('a'+i%3))+"?q=%27")
	}
	if signIns != 0 || checks > 3+3 {
		t.Errorf("%d sign-ins, %d pages asked for to check the session", signIns, checks-3)
	}
}
