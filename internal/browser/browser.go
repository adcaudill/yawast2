// Package browser runs a headless Chrome or Chromium shared by the checks
// that need one: rendering client-side applications for discovery, and
// observing what page scripts do. The browser starts on first use and is
// shared through a Pool; each check works in its own tab. Page loads go
// through the scan's rate limiter and request count, and the browser uses
// the scan's proxy, User-Agent, extra headers, and cookie.
package browser

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// ErrNotFound reports that no Chrome or Chromium executable was found.
var ErrNotFound = errors.New("no Chrome or Chromium found (set --browser)")

// Find returns the Chrome or Chromium executable: configured, or the first
// found in PATH or the usual install locations; "" if none.
func Find(configured string) string {
	if configured != "" {
		if p, err := exec.LookPath(configured); err == nil {
			return p
		}
		return ""
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	var paths []string
	switch runtime.GOOS {
	case "darwin":
		paths = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	case "windows":
		paths = []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// Config is how the browser presents itself.
type Config struct {
	Exec      string // executable; "" to find one
	Proxy     *url.URL
	UserAgent string
	// Account rate-limits and counts each page load (httpx.Client.Account).
	Account func(context.Context) error
	// ClientCert is a TLS client certificate for the hosts ClientCertFor
	// accepts: the browser reaches them through a local proxy that presents
	// it (certProxy).
	ClientCert    *tls.Certificate
	ClientCertFor func(host string) bool
}

// Pool is a lazily started browser.
type Pool struct {
	cfg   Config
	creds credentials
	once  sync.Once
	err   error

	allocCancel, browserCancel context.CancelFunc
	browserCtx                 context.Context
	certProxy                  *certProxy
}

// NewPool returns a pool; the browser starts on the first NewTab.
func NewPool(cfg Config) *Pool { return &Pool{cfg: cfg} }

// Available reports whether a browser executable exists.
func (p *Pool) Available() bool { return Find(p.cfg.Exec) != "" }

func (p *Pool) start() error {
	p.once.Do(func() {
		exe := Find(p.cfg.Exec)
		if exe == "" {
			p.err = ErrNotFound
			return
		}
		opts := append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.ExecPath(exe),
			chromedp.IgnoreCertErrors,
			chromedp.NoSandbox, // CI containers run as root
			chromedp.DisableGPU,
			// A desktop's window: at headless Chrome's default (800x600),
			// responsive pages fold controls into menus (Keycloak's
			// account console hides "Set up" and "Delete" behind one).
			chromedp.WindowSize(1366, 900),
		)
		if p.cfg.UserAgent != "" {
			opts = append(opts, chromedp.Flag("user-agent", p.cfg.UserAgent))
		}
		switch {
		case p.cfg.ClientCert != nil:
			forHost := p.cfg.ClientCertFor
			if forHost == nil {
				forHost = func(string) bool { return true }
			}
			cp, err := startCertProxy(p.cfg.ClientCert, forHost, p.cfg.Proxy)
			if err != nil {
				p.err = err
				return
			}
			p.certProxy = cp
			// Through the proxy, loopback targets included (Chrome sends
			// those direct by default).
			opts = append(opts, chromedp.Flag("proxy-server", cp.URL()), chromedp.Flag("proxy-bypass-list", "<-loopback>"))
		case p.cfg.Proxy != nil:
			opts = append(opts, chromedp.Flag("proxy-server", p.cfg.Proxy.String()))
		}
		// The browser outlives any one check: it is closed by Close.
		allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
		browserCtx, browserCancel := chromedp.NewContext(allocCtx)
		if err := chromedp.Do(browserCtx); err != nil { // start it
			browserCancel()
			allocCancel()
			p.err = err
			return
		}
		p.allocCancel, p.browserCancel, p.browserCtx = allocCancel, browserCancel, browserCtx
	})
	return p.err
}

// Close stops the browser, if it started.
func (p *Pool) Close() {
	if p.browserCancel != nil {
		p.browserCancel()
		p.allocCancel()
	}
	if p.certProxy != nil {
		p.certProxy.Close()
	}
}

// Request is a request a page's scripts made (XHR or fetch).
type Request struct {
	Method      string
	URL         string
	ContentType string
	Body        string
	Headers     map[string]string
	Page        string // the page that made it
	Status      int    // the response's status, once received (0 before)
	// ClearSiteData is the response's Clear-Site-Data header, from any hop
	// of a redirect.
	ClearSiteData string
	// Cookie is the browser's cookies for the request's URL when it was
	// collected, as a Cookie header value: the request's headers don't
	// include them. Set by the caller (Tab.Cookies).
	Cookie string
	// Frames are a WebSocket's text messages, sent and received, in order,
	// while it was captured (at most maxFrames, each cut to maxFrameBytes).
	Frames []Frame
	id     network.RequestID
}

// Frame is a WebSocket text message the page sent, or received.
type Frame struct {
	Sent bool
	Data string
}

// Limits on a WebSocket's frames kept.
const (
	maxFrames     = 30
	maxFrameBytes = 16 << 10
)

// MethodWebSocket is the Method of a Request that is a WebSocket the page
// opened (its URL is ws: or wss:).
const MethodWebSocket = "WEBSOCKET"

// Tab is one browser tab.
type Tab struct {
	ctx    context.Context
	cancel context.CancelFunc
	pool   *Pool

	mu       sync.Mutex
	scope    func(host string) bool // nil: every host
	inflight map[network.RequestID]bool
	last     time.Time // last network activity
	// sending are the requests in flight that send something (not a GET),
	// and when each began.
	sending  map[network.RequestID]time.Time
	requests []Request
	// loaded are the files the pages loaded by GET in scope: frames'
	// documents, scripts, and stylesheets (Loaded).
	loaded []string
	byID   map[network.RequestID]int // index in requests
	page   string
	// captureDocuments also captures document requests (a form's
	// submission), while a login is submitted; captureNavigation captures
	// GET documents too (a sign-out link).
	captureDocuments  bool
	captureNavigation bool
	// quiet replaces QuietTime for this tab (SetQuiet).
	quiet time.Duration
	// intercepting says the tab's requests are paused to add the pool's
	// credentials; tapped, that a Tap continues them (adding them too).
	intercepting, tapped bool
	// isolated is a tab in a browser context of its own: it gets the
	// pool's credentials without the scan's session.
	isolated bool
	// passkey is the tab's virtual authenticator, if it has one;
	// watchingKeys, that pages note their requests for one (WatchWebAuthn).
	passkey      *passkeyState
	watchingKeys bool
}

// SetQuiet sets how long the network must be quiet for a page to count as
// settled, in place of QuietTime: shorter for checks that load the same
// page many times and wait for what they need themselves.
func (t *Tab) SetQuiet(d time.Duration) {
	t.mu.Lock()
	t.quiet = d
	t.mu.Unlock()
}

// NewTab opens a tab, applying the configured headers and cookie. onEvent,
// if not nil, receives every event of the tab (see chromedp.Listen: it must
// return quickly and must not run commands). Canceling ctx closes the tab.
func (p *Pool) NewTab(ctx context.Context, onEvent func(any)) (*Tab, error) {
	return p.newTab(ctx, onEvent, false)
}

// NewIsolatedTab opens a tab in a browser context of its own: its cookies
// and storage are its own, and go when it closes. For work that must not
// share a session with other tabs (sending forms tied to one). It sends
// --header and --cookie, never the scan's session.
func (p *Pool) NewIsolatedTab(ctx context.Context, onEvent func(any)) (*Tab, error) {
	return p.newTab(ctx, onEvent, true, chromedp.WithNewBrowserContext())
}

func (p *Pool) newTab(ctx context.Context, onEvent func(any), isolated bool, opts ...chromedp.ContextOption) (*Tab, error) {
	if err := p.start(); err != nil {
		return nil, err
	}
	tctx, cancel := chromedp.NewContext(p.browserCtx, opts...)
	t := &Tab{ctx: tctx, cancel: cancel, pool: p, inflight: map[network.RequestID]bool{}, sending: map[network.RequestID]time.Time{}, isolated: isolated}
	stop := context.AfterFunc(ctx, cancel)
	t.cancel = func() { stop(); cancel() }
	// The first command creates the tab's target, which lives as long as
	// the context that command ran on: it runs on the tab's own, and a
	// watchdog cancels that if Chrome doesn't answer in time (a stalled
	// browser would otherwise hold the check, and the scan, for good).
	watchdog := time.AfterFunc(commandTimeout, cancel)
	err := chromedp.Listen(tctx, func(ev any) {
		t.observe(ev)
		t.credentialEvent(ev)
		t.passkeyEvent(ev)
		if onEvent != nil {
			onEvent(ev)
		}
	})
	if err == nil {
		_, err = chromedp.Call(tctx, network.Enable, network.EnableParams{})
	}
	if !watchdog.Stop() {
		// It fired: the tab is cancelled, whatever the commands returned.
		err = fmt.Errorf("browser: Chrome didn't open a tab within %s", commandTimeout)
	}
	if err == nil {
		err = t.applyCredentials()
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	go t.dismissDialogs()
	return t, nil
}

// SetScope limits request capture and the settling wait to hosts for which
// in returns true: third-party analytics and telemetry, which can keep a
// page's network busy indefinitely, are then ignored.
func (t *Tab) SetScope(in func(host string) bool) {
	t.mu.Lock()
	t.scope = in
	t.mu.Unlock()
}

func (t *Tab) inScope(rawURL string) bool {
	if t.scope == nil {
		return true
	}
	u, err := url.Parse(rawURL)
	return err == nil && t.scope(u.Hostname())
}

// Context is the tab's chromedp context, for commands of the caller's own.
func (t *Tab) Context() context.Context { return t.ctx }

// Close closes the tab.
func (t *Tab) Close() { t.cancel() }

func (t *Tab) dismissDialogs() {
	// Dialogs (alert, confirm) block the page until handled.
	for _, err := range chromedp.Events(t.ctx, page.JavascriptDialogOpening) {
		if err != nil {
			return
		}
		_, _ = call(t.ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false})
	}
}

func (t *Tab) observe(ev any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		if e.Request == nil || !t.inScope(e.Request.URL) {
			return
		}
		t.inflight[e.RequestID] = true
		// A redirect keeps the request's ID: its GET is no longer sending.
		if m := e.Request.Method; m == "GET" || m == "HEAD" || m == "OPTIONS" {
			delete(t.sending, e.RequestID)
		} else {
			t.sending[e.RequestID] = time.Now()
		}
		t.last = time.Now()
		switch e.Type {
		case "Script", "Stylesheet", "Document":
			// Documents include the page's own (a page already) and its
			// frames'.
			if e.Request.Method == "GET" && len(t.loaded) < maxLoaded {
				t.loaded = append(t.loaded, e.Request.URL)
			}
		}
		// A redirect reuses the request ID: the earlier hop's response
		// arrives with the next hop.
		if e.RedirectResponse != nil {
			if i, ok := t.byID[e.RequestID]; ok && i < len(t.requests) {
				t.requests[i].Status = int(e.RedirectResponse.Status)
				if v := header(e.RedirectResponse.Headers, "Clear-Site-Data"); v != "" {
					t.requests[i].ClearSiteData = v
				}
			}
		}
		if e.Type == "XHR" || e.Type == "Fetch" ||
			(e.Type == "Document" && (t.captureNavigation || (t.captureDocuments && e.Request.Method != "GET"))) {
			r := Request{Method: e.Request.Method, URL: e.Request.URL, Page: t.page, Headers: map[string]string{}, id: e.RequestID}
			for k, v := range e.Request.Headers {
				s, _ := v.(string)
				r.Headers[k] = s
				if strings.EqualFold(k, "Content-Type") {
					r.ContentType = s
				}
			}
			for _, entry := range e.Request.PostDataEntries {
				r.Body += string(entry.Bytes)
			}
			if t.byID == nil {
				t.byID = map[network.RequestID]int{}
			}
			t.byID[e.RequestID] = len(t.requests)
			t.requests = append(t.requests, r)
		}
	case *network.EventWebSocketCreated:
		// A WebSocket the page opened: recorded as a request with the
		// method WEBSOCKET, for http.websocket.
		if !t.inScope(e.URL) {
			return
		}
		if t.byID == nil {
			t.byID = map[network.RequestID]int{}
		}
		t.byID[e.RequestID] = len(t.requests)
		t.requests = append(t.requests, Request{Method: MethodWebSocket, URL: e.URL, Page: t.page, Headers: map[string]string{}, id: e.RequestID})
	case *network.EventWebSocketWillSendHandshakeRequest:
		if i, ok := t.byID[e.RequestID]; ok && e.Request != nil && i < len(t.requests) && t.requests[i].Method == MethodWebSocket {
			for k, v := range e.Request.Headers {
				if s, ok := v.(string); ok && !strings.EqualFold(k, "Cookie") {
					t.requests[i].Headers[k] = s
				}
			}
		}
	case *network.EventWebSocketHandshakeResponseReceived:
		if i, ok := t.byID[e.RequestID]; ok && e.Response != nil && i < len(t.requests) && t.requests[i].Method == MethodWebSocket {
			t.requests[i].Status = int(e.Response.Status)
		}
	case *network.EventWebSocketFrameSent:
		t.frame(e.RequestID, e.Response, true)
	case *network.EventWebSocketFrameReceived:
		t.frame(e.RequestID, e.Response, false)
	case *network.EventResponseReceived:
		if i, ok := t.byID[e.RequestID]; ok && e.Response != nil && i < len(t.requests) {
			t.requests[i].Status = int(e.Response.Status)
			if v := header(e.Response.Headers, "Clear-Site-Data"); v != "" {
				t.requests[i].ClearSiteData = v
			}
		}
	case *network.EventLoadingFinished:
		delete(t.sending, e.RequestID)
		if t.inflight[e.RequestID] {
			delete(t.inflight, e.RequestID)
			t.last = time.Now()
		}
	case *network.EventLoadingFailed:
		delete(t.sending, e.RequestID)
		if t.inflight[e.RequestID] {
			delete(t.inflight, e.RequestID)
			t.last = time.Now()
		}
	}
}

// Timing for page loads.
var (
	LoadTimeout = 20 * time.Second
	QuietTime   = 500 * time.Millisecond  // no network activity for this long counts as settled
	LongRequest = 1500 * time.Millisecond // requests still open this long after the last activity (long polls, streams) are ignored
	MaxSettle   = 4 * time.Second
)

// Navigate loads u (counted against the rate limit), then waits for the
// page's scripts to settle: no network activity for QuietTime, or MaxSettle.
func (t *Tab) Navigate(ctx context.Context, u string) error {
	if t.pool.cfg.Account != nil {
		if err := t.pool.cfg.Account(ctx); err != nil {
			return err
		}
	}
	t.mu.Lock()
	t.page = u
	t.last = time.Now() // the page's scripts start after this: wait at least QuietTime
	t.mu.Unlock()
	lctx, cancel := context.WithTimeout(t.ctx, LoadTimeout)
	defer cancel()
	err := chromedp.Do(lctx, chromedp.Navigate(u))
	t.Settle(ctx)
	return err
}

// Settle waits for network activity to stop (see Navigate).
func (t *Tab) Settle(ctx context.Context) {
	deadline := time.Now().Add(MaxSettle)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		t.mu.Lock()
		idle := time.Since(t.last)
		q := QuietTime
		if t.quiet > 0 {
			q = t.quiet
		}
		quiet := (len(t.inflight) == 0 && idle >= q) || idle >= LongRequest
		t.mu.Unlock()
		if quiet {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// MaxAnswer bounds the wait for a form's answer (settleAnswer).
var MaxAnswer = 15 * time.Second

// settleAnswer settles after a form is submitted (since then), however
// long the site takes to answer it, up to MaxAnswer: Settle gives up on a
// request open longer than LongRequest, and a form still shown while the
// site is busy would pass for a refusal. A page that has moved on isn't
// waited for.
func (t *Tab) settleAnswer(ctx context.Context, since time.Time) {
	from, _ := Evaluate[string](t, "location.href")
	t.Settle(ctx)
	waited := false
	for deadline := since.Add(MaxAnswer); time.Now().Before(deadline) && ctx.Err() == nil; time.Sleep(100 * time.Millisecond) {
		t.mu.Lock()
		busy := false
		for _, began := range t.sending {
			busy = busy || !began.Before(since)
		}
		t.mu.Unlock()
		if !busy {
			break
		}
		if now, err := Evaluate[string](t, "location.href"); err == nil && now != from {
			break
		}
		waited = true
	}
	if waited {
		t.Settle(ctx) // what the page does with it
	}
}

// WaitIdle waits until the tab has had no request in flight for quiet,
// however long the requests take, or max passes.
func (t *Tab) WaitIdle(ctx context.Context, quiet, max time.Duration) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		t.mu.Lock()
		idle := len(t.inflight) == 0 && time.Since(t.last) >= quiet
		t.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Snapshot returns the rendered document and the page's current URL (which
// differs from the one loaded after client-side redirects).
func (t *Tab) Snapshot() (html, location string, err error) {
	html, err = chromedp.Run(t.ctx, chromedp.Evaluate[string]("document.documentElement.outerHTML"))
	if err != nil {
		return "", "", err
	}
	location, err = chromedp.Run(t.ctx, chromedp.Evaluate[string]("location.href"))
	return html, location, err
}

// Evaluate runs a script in the page and returns its result.
func Evaluate[T any](t *Tab, script string) (T, error) {
	// A page that never answers (one navigating away as the script runs,
	// or stuck in a script of its own) would hold the check forever.
	ctx, cancel := context.WithTimeout(t.ctx, evaluateTimeout)
	defer cancel()
	return chromedp.Run(ctx, chromedp.Evaluate[T](script))
}

// clearInput is a script's function that empties an input before it's typed
// in, as a person would: a page that keeps the value itself (React's)
// doesn't see a bare value = "", puts the old text back the next time it
// draws, and what's typed is added to it.
const clearInput = `(e => { if (!e.value) return;
  const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value');
  if (d && d.set) d.set.call(e, ''); else e.value = '';
  e.dispatchEvent(new Event('input', {bubbles: true})); })`

// evaluateTimeout bounds one script run in a page.
const evaluateTimeout = 30 * time.Second

// commandTimeout bounds one CDP command (opening a tab, setting cookies,
// a screenshot): Chrome answers these at once unless it has stalled.
const commandTimeout = 30 * time.Second

// call runs one CDP command on ctx (a tab's, whose target exists), bounded
// by commandTimeout: a browser that stops answering (Chrome starved under
// load) fails the command instead of holding the check that sent it, and
// the scan, until the run's own deadline.
func call[P, R any](ctx context.Context, cmd cdp.Command[P, R], params P) (R, error) {
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	return chromedp.Call(cctx, cmd, params)
}

// frame records a WebSocket's text message on its request (t.mu held).
func (t *Tab) frame(id network.RequestID, f *network.WebSocketFrame, sent bool) {
	i, ok := t.byID[id]
	if !ok || f == nil || f.Opcode != 1 || i >= len(t.requests) || t.requests[i].Method != MethodWebSocket ||
		len(t.requests[i].Frames) >= maxFrames {
		return
	}
	d := f.PayloadData
	if len(d) > maxFrameBytes {
		d = d[:maxFrameBytes]
	}
	t.requests[i].Frames = append(t.requests[i].Frames, Frame{Sent: sent, Data: string(d)})
}

// Requests returns the XHR and fetch requests captured so far, and the
// WebSockets opened (Method MethodWebSocket), and clears them.
func (t *Tab) Requests() []Request {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.requests
	t.requests, t.byID = nil, nil
	return out
}

// maxLoaded bounds the files a tab records (Loaded).
const maxLoaded = 500

// Loaded returns the files in scope the pages loaded by GET so far
// (frames' documents, scripts, stylesheets: what their HTML may not name,
// a frame a script added), and clears them.
func (t *Tab) Loaded() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.loaded
	t.loaded = nil
	return out
}

// header finds a header in DevTools' headers, whatever its case.
func header(h network.Headers, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}

// StorageEntry is one item in a page's localStorage or sessionStorage.
type StorageEntry struct {
	Area  string `json:"area"` // localStorage or sessionStorage
	Key   string `json:"key"`
	Value string `json:"value"`
}

// readStorage lists both storage areas of the page's origin. An area the
// page can't read (a sandboxed or opaque origin) is skipped.
const readStorage = `(() => {
  const out = [];
  for (const area of ['localStorage', 'sessionStorage']) {
    try {
      const s = window[area];
      for (let i = 0; i < s.length; i++) { const k = s.key(i); out.push({area, key: k, value: String(s.getItem(k))}); }
    } catch (e) {}
  }
  return out;
})()`

// Storage returns what the current page's origin keeps in localStorage and
// sessionStorage.
func (t *Tab) Storage() ([]StorageEntry, error) {
	return Evaluate[[]StorageEntry](t, readStorage)
}
