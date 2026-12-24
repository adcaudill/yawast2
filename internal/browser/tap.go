package browser

import (
	"runtime"
	"strings"
	"sync"

	browsercdp "github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Outbound is something a page sent: a request of any kind (a script's
// XHR or fetch, a beacon, an image pixel, a navigation), to any host, or a
// WebSocket message.
type Outbound struct {
	Method    string
	URL       string
	Type      string // the resource type (XHR, Fetch, Ping, Image, Script, Document, ...), or "WebSocket"
	Headers   map[string]string
	Body      []byte
	Page      string // the page it was sent from
	WebSocket bool
	// Blocked is true when the tap's decision answered it in the browser:
	// it never reached the network.
	Blocked bool
}

// Tap captures everything the tab sends, from now until the tab closes.
// Every request is paused before it is sent and passed to block: when it
// returns true, the request is answered in the browser with an empty 200
// and never leaves; otherwise it continues. The request waits for block:
// it should be quick. WebSocket messages can't be held: they are
// captured as they are sent.
type Tap struct {
	tab    *Tab
	block  func(Outbound) bool
	status int64 // what a held request is answered with

	mu   sync.Mutex
	out  []Outbound
	ws   map[network.RequestID]string // WebSocket URLs, by request
	wg   sync.WaitGroup
	page func() string
	done bool // stopped: the tab's own handler continues requests
}

// StartTap starts capturing (see Tap). block may be nil: nothing is
// blocked.
func (t *Tab) StartTap(block func(Outbound) bool) (*Tap, error) { return t.startTap(block, 200) }

func (t *Tab) startTap(block func(Outbound) bool, status int64) (*Tap, error) {
	tp := &Tap{tab: t, block: block, status: status, ws: map[network.RequestID]string{}, page: func() string {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.page
	}}
	if err := chromedp.Listen(t.ctx, tp.event); err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.tapped = true
	t.mu.Unlock()
	if err := t.enableFetch(); err != nil {
		return nil, err
	}
	return tp, nil
}

func (tp *Tap) record(o Outbound) {
	tp.mu.Lock()
	tp.out = append(tp.out, o)
	tp.mu.Unlock()
}

func (tp *Tap) event(ev any) {
	switch e := ev.(type) {
	case *fetch.EventRequestPaused:
		if e.Request == nil || tp.stopped() {
			return
		}
		o := Outbound{Method: e.Request.Method, URL: e.Request.URL, Type: string(e.ResourceType), Headers: map[string]string{}, Page: tp.page()}
		if e.Request.URLFragment != "" {
			o.URL += e.Request.URLFragment
		}
		for k, v := range e.Request.Headers {
			s, _ := v.(string)
			o.Headers[k] = s
		}
		for _, entry := range e.Request.PostDataEntries {
			o.Body = append(o.Body, entry.Bytes...)
		}
		id, netID, more := e.RequestID, e.NetworkID, e.Request.HasPostData && len(o.Body) == 0
		tp.wg.Add(1)
		go func() {
			defer tp.wg.Done()
			if more && netID != "" { // too long to come with the event
				if r, err := call(tp.tab.ctx, network.GetRequestPostData, network.GetRequestPostDataParams{RequestID: netID}); err == nil {
					o.Body = r.PostData
				}
			}
			if tp.block != nil && tp.block(o) {
				o.Blocked = true
			}
			tp.record(o)
			if o.Blocked {
				_, _ = call(tp.tab.ctx, fetch.FulfillRequest, fetch.FulfillRequestParams{RequestID: id, ResponseCode: tp.status,
					ResponseHeaders: []*fetch.HeaderEntry{{Name: "Content-Type", Value: "text/plain"}, {Name: "Access-Control-Allow-Origin", Value: "*"}}})
				return
			}
			params := tp.tab.continueParams(e)
			_, _ = call(tp.tab.ctx, fetch.ContinueRequest, params)
		}()
	case *network.EventWebSocketCreated:
		tp.mu.Lock()
		tp.ws[e.RequestID] = e.URL
		tp.mu.Unlock()
	case *network.EventWebSocketFrameSent:
		if e.Response == nil {
			return
		}
		tp.mu.Lock()
		u := tp.ws[e.RequestID]
		tp.mu.Unlock()
		tp.record(Outbound{Method: "SEND", URL: u, Type: "WebSocket", WebSocket: true, Body: e.Response.PayloadData, Page: tp.page()})
	}
}

// Drain returns what was captured since the last call.
func (tp *Tap) Drain() []Outbound {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	out := tp.out
	tp.out = nil
	return out
}

// Stop stops pausing requests (unless the tab pauses them to add its
// credentials, which it goes on doing).
func (tp *Tap) Stop() {
	t := tp.tab
	t.mu.Lock()
	t.tapped = false
	keep := t.intercepting
	t.mu.Unlock()
	tp.mu.Lock()
	tp.done = true
	tp.mu.Unlock()
	if !keep {
		_, _ = call(t.ctx, fetch.Disable, cdp.Empty{})
	}
	tp.wg.Wait()
}

func (tp *Tap) stopped() bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return tp.done
}

// AsVisitor makes the tab's pages see a browser, not an automated one:
// navigator.webdriver is false, and the client hints name Chrome, not
// HeadlessChrome (the user agent string is unchanged). Analytics, session
// replay, and error reporting libraries stop sending for automated
// browsers (PostHog, for one), which would hide what they send for the
// site's real visitors.
func (t *Tab) AsVisitor() error {
	_, err := call(t.ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
		Source: `Object.defineProperty(Navigator.prototype, 'webdriver', {get: () => false, configurable: true});`})
	if err != nil {
		return err
	}
	ver, err := chromedp.CallBrowser(t.ctx, browsercdp.GetVersion, cdp.Empty{})
	if err != nil {
		return err
	}
	major := "0"
	if _, v, ok := strings.Cut(ver.Product, "/"); ok {
		major, _, _ = strings.Cut(v, ".")
	}
	ua := ver.UserAgent
	if t.pool.cfg.UserAgent != "" {
		ua = t.pool.cfg.UserAgent
	}
	ua = strings.ReplaceAll(ua, "HeadlessChrome", "Chrome")
	brands := []*emulation.UserAgentBrandVersion{{Brand: "Chromium", Version: major}, {Brand: "Google Chrome", Version: major}, {Brand: "Not.A/Brand", Version: "99"}}
	platform := map[string]string{"darwin": "macOS", "windows": "Windows", "linux": "Linux"}[runtime.GOOS]
	_, err = call(t.ctx, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{UserAgent: ua,
		UserAgentMetadata: &emulation.UserAgentMetadata{Brands: brands, FullVersionList: brands, Platform: platform, Architecture: "x86", Bitness: "64"}})
	return err
}
