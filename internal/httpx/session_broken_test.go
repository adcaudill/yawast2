package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	if r.URL.Path == "/app.js" { // needs no session
		return
	}
	if v := r.URL.Query().Get("site"); v != "" {
		a.site[c.Value] = v
	}
	// The answer to the form that breaks the session is still well.
	if v := r.PostFormValue("lang"); v != "" && v != "1" {
		defer func() { a.site[c.Value] = "lang" }()
	}
	if a.down || a.site[c.Value] != "default" {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "text/html")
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
			get("/app.js")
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

// TestEndedSession: a value that ends the session, time after time, is
// found too, rather than signing in again until the scan gives up.
func TestEndedSession(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	live, issued := map[string]bool{}, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		c, err := r.Cookie("sid")
		if r.URL.Path == "/login" || r.URL.Path == "/app.js" {
			return
		}
		if v := r.URL.Query().Get("site"); err == nil && v != "" && v != "default" {
			delete(live, c.Value)
		}
		if err != nil || !live[c.Value] {
			http.Redirect(w, r, "/login", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(context.Context) (*Session, error) {
		mu.Lock()
		defer mu.Unlock()
		issued++
		id := fmt.Sprintf("s%d", issued)
		live[id] = true
		return &Session{Cookie: "sid=" + id}, nil
	}
	s, _ := signIn(context.Background())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, Restore: signIn})
	for _, p := range []string{"/a", "/b", "/c"} {
		_, _ = c.Get(context.Background(), srv.URL+p)
	}
	for i := range 40 {
		_, _ = c.Get(context.Background(), fmt.Sprintf("%s/%c?q=1&site=yw%d", srv.URL, 'a'+i%3, i))
	}
	ex, err := c.Get(context.Background(), srv.URL+"/a")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := c.SessionStats()
	if ex.Response.StatusCode != 200 || st.Failed || !slices.Equal(st.BrokenBy, []string{"site"}) || issued > 12 {
		t.Errorf("page %d; %+v; %d sign-ins", ex.Response.StatusCode, st, issued)
	}
}

// TestBrokenByForm: a form's field that breaks the session (OpenEMR's
// languageChoice) is found too, with only forms sent since.
func TestBrokenByForm(t *testing.T) {
	t.Parallel()
	a := &brokenApp{}
	c, base := a.client(t)
	for _, p := range []string{"/a", "/b", "/c"} {
		_, _ = c.Get(context.Background(), base+p)
	}
	post := func(body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, base+"/form", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ex, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return ex.Response.StatusCode, string(ex.Body)
	}
	post("name=x&lang=1")
	post("name=x&lang=1%7Cid")
	for i := range 12 {
		post(fmt.Sprintf("name=y%d&lang=1", i))
	}
	st, _ := c.SessionStats()
	if st.Broken != 1 || !slices.Equal(st.BrokenBy, []string{"lang"}) {
		t.Fatalf("%+v", st)
	}
	if st, body := post("name=z&lang=1"); st != 200 || !strings.HasPrefix(body, "page for ") {
		t.Errorf("the form afterwards: %d %s", st, body)
	}
	if _, body := post("name=z&lang=2"); body != "sign in" {
		t.Errorf("another value went in the session: %s", body)
	}
}

// TestBrokenWhileEditing: the session breaks during the tests of an edit
// form, whose record is still to be put back. The scan goes on, and the
// record is, also after the edits sent again to find which one broke it.
func TestBrokenWhileEditing(t *testing.T) {
	t.Parallel()
	a := &brokenApp{}
	c, base := a.client(t)
	for _, p := range []string{"/a", "/b", "/c", "/d", "/edit"} {
		if _, err := c.Get(context.Background(), base+p); err != nil {
			t.Fatal(err)
		}
	}
	form := func(ctx context.Context, lang string) *http.Request {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/edit", strings.NewReader("name=x&lang="+lang))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	var restored atomic.Int32
	ctx, putBack := c.DeferRestore(WithRestore(context.Background(), func(ctx context.Context) (*http.Request, error) {
		restored.Add(1)
		return form(ctx, "1"), nil
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.Do(form(WithEditValue(ctx, "1", true), "1"))
		_, _ = c.Do(form(WithEditValue(ctx, "ywx", false), "ywx"))
		for _, p := range []string{"/a", "/b"} {
			_, _ = c.Get(context.Background(), base+p)
		}
		// The third address to fail: the session is checked, with the last
		// edit not put back yet.
		_, _ = c.Do(form(WithEditValue(ctx, "ywy", false), "ywy"))
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the scan stands still")
	}
	st, _ := c.SessionStats()
	before := restored.Load()
	putBack()
	if st.Broken != 1 || !slices.Equal(st.BrokenBy, []string{"lang"}) || before == 0 || restored.Load() != before+1 {
		t.Errorf("%+v; put back %d times, then %d", st, before, restored.Load())
	}
	if ex, err := c.Get(context.Background(), base+"/a"); err != nil || ex.Response.StatusCode != 200 {
		t.Errorf("afterwards: %v %v", ex, err)
	}
}

// TestBrokenInTwo: a value that first empties the session, and is kept in
// it the second time (OpenEMR's site), is found. One page that fails in any
// session doesn't hide that the others work in a new one.
func TestBrokenInTwo(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	site, issued, flaky := map[string]string{}, 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		c, err := r.Cookie("sid")
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if v := r.URL.Query().Get("site"); v != "" && v != site[c.Value] {
			if site[c.Value] != "" {
				site[c.Value] = ""
				return
			}
			site[c.Value] = v
		}
		if s := site[c.Value]; s != "" && s != "default" || flaky && r.URL.Path == "/a" {
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(context.Context) (*Session, error) {
		mu.Lock()
		defer mu.Unlock()
		issued++
		id := fmt.Sprintf("s%d", issued)
		site[id] = "default"
		return &Session{Cookie: "sid=" + id}, nil
	}
	s, _ := signIn(context.Background())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{CookieNames: []string{"sid"}, Restore: signIn})
	paths := []string{"/a", "/b", "/c", "/d"}
	for _, p := range paths {
		_, _ = c.Get(context.Background(), srv.URL+p)
	}
	mu.Lock()
	flaky = true
	mu.Unlock()
	_, _ = c.Get(context.Background(), srv.URL+"/b?x=1&site=yw1")
	_, _ = c.Get(context.Background(), srv.URL+"/b?x=2&site=yw1")
	for range 10 {
		_, _ = c.Get(context.Background(), srv.URL+"/a")
	}
	st, _ := c.SessionStats()
	if st.Broken != 1 || !slices.Equal(st.BrokenBy, []string{"site"}) {
		t.Errorf("%+v", st)
	}
}

// TestShortSession: a session good for a few requests is no parameter's
// doing: none is blamed, which would leave it untested in the session.
func TestShortSession(t *testing.T) {
	t.Parallel()
	for _, uses := range []int{3, 4, 5, 6} {
		var mu sync.Mutex
		left, issued := map[string]int{}, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			c, err := r.Cookie("sid")
			if r.URL.Path == "/login" {
				return
			}
			if err != nil || left[c.Value] == 0 {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			left[c.Value]--
		}))
		t.Cleanup(srv.Close)
		c, err := New(DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		signIn := func(context.Context) (*Session, error) {
			mu.Lock()
			defer mu.Unlock()
			issued++
			id := fmt.Sprintf("s%d", issued)
			left[id] = uses
			return &Session{Cookie: "sid=" + id}, nil
		}
		s, _ := signIn(context.Background())
		c.SetSession(s)
		c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, Restore: signIn, MaxRestores: 100})
		for i := range 30 {
			_, _ = c.Get(context.Background(), fmt.Sprintf("%s/%c?id=%d", srv.URL, 'a'+i%3, i))
		}
		if st, _ := c.SessionStats(); len(st.BrokenBy) > 0 || st.Lost == 0 {
			t.Errorf("%d uses: %+v", uses, st)
		}
	}
}
