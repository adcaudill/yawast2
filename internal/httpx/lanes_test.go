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
)

// laneApp has sessions, each a cookie, all of one account.
type laneApp struct {
	mu     sync.Mutex
	next   int
	valid  map[string]bool
	most   int  // sessions the account may have; 0: any number
	broken bool // no more sign-ins
	used   map[string]int
}

func (a *laneApp) signIn(context.Context) (*Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.broken {
		return nil, errors.New("too many sign-ins")
	}
	if a.most > 0 && len(a.valid) >= a.most {
		clear(a.valid)
	}
	a.next++
	id := fmt.Sprintf("session-%d", a.next)
	a.valid[id] = true
	return &Session{Cookie: "sid=" + id, Secrets: []string{id}}, nil
}

func (a *laneApp) end(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.valid, id)
}

func newLaneApp(t *testing.T, most int) (*laneApp, *Client, string) {
	t.Helper()
	a := &laneApp{valid: map[string]bool{}, used: map[string]int{}, most: most}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if ck, err := r.Cookie("sid"); err == nil {
			id = ck.Value
		}
		a.mu.Lock()
		ok := a.valid[id]
		a.used[id]++
		a.mu.Unlock()
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = fmt.Fprintf(w, "in %s", id)
	}))
	t.Cleanup(srv.Close)
	c, _ := New(DefaultOptions())
	s, _ := a.signIn(t.Context())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CookieNames: []string{"sid"}, CheckURL: srv.URL + "/me", Restore: a.signIn, Another: a.signIn})
	return a, c, srv.URL
}

func laneGet(t *testing.T, ctx context.Context, c *Client, u string) string {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	ex, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(ex.Body)
}

// TestLanes: tests at once each get a session of their own, up to the
// number asked for; then they share the scan's; one given back is used
// again, and no more are opened than needed.
func TestLanes(t *testing.T) {
	t.Parallel()
	_, c, u := newLaneApp(t, 0)
	one, done1 := c.Lane(t.Context(), 3)
	two, done2 := c.Lane(t.Context(), 3)
	three, done3 := c.Lane(t.Context(), 3)
	four, done4 := c.Lane(t.Context(), 3)
	for i, want := range []string{"in session-1", "in session-2", "in session-3", "in session-1"} {
		if got := laneGet(t, []context.Context{one, two, three, four}[i], c, u+"/a"); got != want {
			t.Errorf("test %d: %q, want %q", i+1, got, want)
		}
	}
	done2()
	again, done5 := c.Lane(t.Context(), 3)
	if got := laneGet(t, again, c, u+"/a"); got != "in session-2" {
		t.Errorf("a lane given back wasn't used: %q", got)
	}
	for _, f := range []func(){done1, done1, done3, done4, done5} {
		f()
	}
	alone, done6 := c.Lane(t.Context(), 3)
	defer done6()
	if got := laneGet(t, alone, c, u+"/a"); got != "in session-1" {
		t.Errorf("one test at once left the scan's session: %q", got)
	}
	if n, why := c.Lanes(); n != 2 || why != "" {
		t.Errorf("%d lanes opened, off: %q", n, why)
	}
}

// TestLanesOneSession: where an account has one session at a time, the
// scan goes on in one, and signs in no more than once for finding that out.
func TestLanesOneSession(t *testing.T) {
	t.Parallel()
	a, c, u := newLaneApp(t, 1)
	_, done1 := c.Lane(t.Context(), 4)
	defer done1()
	for range 3 {
		ctx, done := c.Lane(t.Context(), 4)
		defer done()
		if got := laneGet(t, ctx, c, u+"/a"); got != "in session-2" {
			t.Errorf("in the wrong session: %q", got)
		}
	}
	if n, why := c.Lanes(); n != 0 || !strings.Contains(why, "ended the scan's session") {
		t.Errorf("%d lanes opened, off: %q", n, why)
	}
	if a.next != 2 {
		t.Errorf("%d sign-ins, want 2", a.next)
	}
}

// TestLaneLost: a lane's lost session is signed in again, and the request
// that showed it sent again; when that fails it's sent in the scan's own
// session, as all are from then on. The scan's own session isn't touched.
func TestLaneLost(t *testing.T) {
	t.Parallel()
	a, c, u := newLaneApp(t, 0)
	_, done1 := c.Lane(t.Context(), 2)
	defer done1()
	ctx, done2 := c.Lane(t.Context(), 2)
	if got := laneGet(t, ctx, c, u+"/a"); got != "in session-2" {
		t.Fatalf("not in a lane: %q", got)
	}
	a.end("session-2")
	if got := laneGet(t, ctx, c, u+"/a"); got != "in session-3" {
		t.Errorf("after the lane's session ended: %q", got)
	}
	a.end("session-3")
	a.mu.Lock()
	a.broken = true
	a.mu.Unlock()
	for range 2 {
		if got := laneGet(t, ctx, c, u+"/a"); got != "in session-1" {
			t.Errorf("a lane that can't be signed in again: %q", got)
		}
	}
	done2()
	st, _ := c.SessionStats()
	if st.Failed || st.Lost != 2 || st.Restored != 1 {
		t.Errorf("stats %+v", st)
	}
	if _, why := c.Lanes(); why == "" {
		t.Error("the lane is still in use")
	}
}

// TestLaneTokens: a form with the scan's session's anti-forgery token goes
// with the lane's own.
func TestLaneTokens(t *testing.T) {
	t.Parallel()
	a := &laneApp{valid: map[string]bool{}, used: map[string]int{}}
	var bad []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("sid")
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost && r.FormValue("csrf_token") != "tok-"+ck.Value {
			a.mu.Lock()
			bad = append(bad, ck.Value+" with "+r.FormValue("csrf_token"))
			a.mu.Unlock()
		}
		_, _ = fmt.Fprintf(w, `<form method="post"><input type="hidden" name="csrf_token" value="tok-%s"></form>`, ck.Value)
	}))
	defer srv.Close()
	c, _ := New(DefaultOptions())
	s, _ := a.signIn(t.Context())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CheckURL: srv.URL + "/me", Restore: a.signIn, Another: a.signIn})
	laneGet(t, t.Context(), c, srv.URL+"/form") // as the crawl does
	_, done1 := c.Lane(t.Context(), 2)
	defer done1()
	ctx, done2 := c.Lane(t.Context(), 2)
	defer done2()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/form", strings.NewReader("q=1&csrf_token=tok-session-1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ex, err := c.Do(req)
	if err != nil || !strings.Contains(string(ex.Body), "tok-session-2") || len(bad) > 0 {
		t.Errorf("err %v, refused %v, answer %s", err, bad, ex.Body)
	}
}

// TestSignedOutTold: a session that ends where the site answers 200 with
// its sign-in form in every page's place is found lost, and the request
// sent again in a new one.
func TestSignedOutTold(t *testing.T) {
	t.Parallel()
	a := &laneApp{valid: map[string]bool{}, used: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("sid")
		a.mu.Lock()
		ok := err == nil && a.valid[ck.Value]
		a.mu.Unlock()
		if !ok {
			_, _ = w.Write([]byte("please sign in"))
			return
		}
		_, _ = fmt.Fprintf(w, "in %s", ck.Value)
	}))
	defer srv.Close()
	c, _ := New(DefaultOptions())
	s, _ := a.signIn(t.Context())
	c.SetSession(s)
	c.SetSessionGuard(&SessionGuard{LoginPath: "/login", CheckURL: srv.URL + "/me", Restore: a.signIn,
		SignedOut: func(ex *Exchange) bool { return string(ex.Body) == "please sign in" }})
	a.end("session-1")
	if got := laneGet(t, t.Context(), c, srv.URL+"/a"); got != "in session-2" {
		t.Errorf("answered %q", got)
	}
}
