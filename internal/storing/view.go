package storing

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// Viewer is another of the scan's accounts, looking at what the scan's own
// stored: a customer's message is often shown only to an administrator. It
// only reads.
type Viewer struct {
	Name, Role string
	// Landing is the page signing in led to, and Pages what the account is
	// shown, found by following links from there.
	Landing string
	Pages   []*httpx.Exchange
	// SignIn makes a new session, for when the one in hand ended, and
	// SignedOut reports a response that says it did.
	SignIn    func(ctx context.Context) (*httpx.Session, error)
	SignedOut func(ex *httpx.Exchange) bool

	mu            sync.Mutex
	session       *httpx.Session
	renewed       int
	checked       time.Time
	gaveUp        bool
	uninformative bool // the landing page looks signed out in a good session
}

// maxViewerSignIns bounds how often a viewer signs in again.
const maxViewerSignIns = 5

// checkViewerEvery is how often at most a viewer's session is checked: it
// may be refused many pages in a row.
const checkViewerEvery = 5 * time.Second

// NewViewer returns the viewer signed in with session.
func NewViewer(name, role string, session *httpx.Session) *Viewer {
	return &Viewer{Name: name, Role: role, session: session}
}

// Session is the account's session, signed in again if the one in hand has
// ended.
func (v *Viewer) Session(ctx context.Context, env *engine.Env) *httpx.Session {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.renewIfEnded(ctx, env)
	return v.session
}

// Get fetches u as the account, signing in again when its session ended.
func (v *Viewer) Get(ctx context.Context, env *engine.Env, u string) (*httpx.Exchange, error) {
	v.mu.Lock()
	s := v.session
	v.mu.Unlock()
	ex, err := env.HTTP.Get(httpx.WithSession(ctx, s), u)
	if err != nil || v.SignedOut == nil || !v.SignedOut(ex) {
		return ex, err
	}
	// A page it may not open looks the same: its own page tells.
	v.mu.Lock()
	if v.session == s {
		v.renewIfEnded(ctx, env)
	}
	again := v.session
	v.mu.Unlock()
	if again == s {
		return ex, nil
	}
	return env.HTTP.Get(httpx.WithSession(ctx, again), u)
}

// renewIfEnded signs in again if the page signing in led to says the
// session ended (mu held).
func (v *Viewer) renewIfEnded(ctx context.Context, env *engine.Env) {
	if v.SignIn == nil || v.SignedOut == nil || v.Landing == "" || v.gaveUp || v.uninformative || time.Since(v.checked) < checkViewerEvery {
		return
	}
	ended := func() (bool, error) {
		ex, err := env.HTTP.Get(httpx.WithSession(ctx, v.session), v.Landing)
		return err == nil && v.SignedOut(ex), err
	}
	first := v.checked.IsZero()
	out, err := ended()
	if err != nil {
		return
	}
	v.checked = time.Now()
	if !out {
		return
	}
	if v.renewed >= maxViewerSignIns {
		v.gaveUp = true
		return
	}
	v.renewed++
	s, err := v.SignIn(ctx)
	if err != nil || s == nil {
		v.gaveUp = true
		env.Log.Debug("another account couldn't sign in again", "account", v.Name, "err", err)
		return
	}
	v.session = s
	if first {
		out, err := ended()
		v.uninformative = err == nil && out // its landing page tells nothing
	}
}

// accounts signs the scan's other accounts in (SetAccounts).
var accounts func(ctx context.Context, env *engine.Env) []*Viewer

// SetAccounts installs the function that returns the scan's other
// accounts, signed in, those with the most access first; checks/auth has
// it, which this package cannot import.
func SetAccounts(f func(ctx context.Context, env *engine.Env) []*Viewer) { accounts = f }

// Viewers are the scan's other accounts (none without --login-user2 or an
// auth section with several).
func Viewers(ctx context.Context, env *engine.Env) []*Viewer {
	if accounts == nil {
		return nil
	}
	return accounts(ctx, env)
}

// View is a page as someone sees it: the scan's own session (Viewer nil)
// or another account, as the server sent it or as the browser drew it.
type View struct {
	URL      string
	Viewer   *Viewer
	Rendered bool
}

// String is the view's URL, and who sees it how.
func (v View) String() string {
	s := v.URL
	if v.Viewer != nil {
		s += " (as " + v.Viewer.Name + ")"
	}
	if v.Rendered {
		s += " (rendered)"
	}
	return s
}

// Fetch gets the page. A rendered one's body is the document the browser
// had once its scripts ran.
func (v View) Fetch(ctx context.Context, env *engine.Env) (*httpx.Exchange, error) {
	if v.Rendered {
		r, err := openRenderer(ctx, env, v.Viewer)
		if err != nil {
			return nil, err
		}
		defer r.close()
		return r.render(ctx, v.URL)
	}
	return get(ctx, env, v.Viewer, v.URL)
}

// get fetches u as viewer, or in the scan's own session.
func get(ctx context.Context, env *engine.Env, viewer *Viewer, u string) (*httpx.Exchange, error) {
	if viewer != nil {
		return viewer.Get(ctx, env, u)
	}
	return env.HTTP.Get(ctx, u)
}

// errNoBrowser says pages can't be rendered.
var errNoBrowser = errors.New("pages can't be rendered: no browser, or rendering is off")

// renderer draws pages in one tab, as one account.
type renderer struct {
	env    *engine.Env
	viewer *Viewer
	tab    *browser.Tab
	done   func()
}

func openRenderer(ctx context.Context, env *engine.Env, viewer *Viewer) (*renderer, error) {
	if env.Settings.Render == "never" {
		return nil, errNoBrowser
	}
	pool, done := env.Browser()
	if !pool.Available() {
		done()
		return nil, errNoBrowser
	}
	open := pool.NewTab
	var session *httpx.Session
	if viewer != nil {
		session = viewer.Session(ctx, env)
		// Headers would go to every host the page loads from, and a token
		// a script keeps isn't known: only a session of cookies.
		if session == nil || session.Cookie == "" || len(session.Headers) > 0 {
			done()
			return nil, errNoBrowser
		}
		open = pool.NewIsolatedTab
	}
	tab, err := open(ctx, nil)
	if err != nil {
		done()
		return nil, err
	}
	if viewer != nil {
		if err := tab.SetCookies(env.Target, session.Cookie); err != nil {
			tab.Close()
			done()
			return nil, err
		}
	}
	host := env.Target.Hostname()
	tab.SetScope(func(h string) bool { return strings.EqualFold(h, host) })
	return &renderer{env: env, viewer: viewer, tab: tab, done: done}, nil
}

func (r *renderer) close() {
	r.tab.Close()
	r.done()
}

// render draws u. The exchange is the server's, with the document drawn as
// its body.
func (r *renderer) render(ctx context.Context, u string) (*httpx.Exchange, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	bare := *pu
	bare.Fragment = ""
	ex, err := get(ctx, r.env, r.viewer, bare.String())
	if err != nil {
		return nil, err
	}
	if pu.Fragment != "" {
		_ = r.tab.Navigate(ctx, "about:blank") // so the app starts on the route
	}
	if err := r.tab.Navigate(ctx, u); err != nil && ctx.Err() != nil {
		return nil, err
	}
	html, loc, err := r.tab.Snapshot()
	if err != nil {
		return nil, err
	}
	if at, err := url.Parse(loc); err != nil || !strings.EqualFold(at.Host, r.env.Target.Host) {
		return nil, errors.New("the page went to another site")
	}
	out, resp := *ex, *ex.Response
	resp.Header = resp.Header.Clone()
	if resp.Header == nil {
		resp.Header = http.Header{}
	}
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	out.Response, out.Body = &resp, []byte(html)
	return &out, nil
}
