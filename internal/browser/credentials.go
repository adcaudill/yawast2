package browser

import (
	"net/url"
	"strings"
	"sync"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// credentials is what a pool's tabs send besides their own cookies (see
// Pool.UseCredentials).
type credentials struct {
	mu   sync.Mutex
	site *url.URL
	of   func(u *url.URL, session bool) httpx.BrowserCredentials
}

func (c *credentials) get() (*url.URL, func(*url.URL, bool) httpx.BrowserCredentials) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.site, c.of
}

// UseCredentials has the pool's tabs send what of returns for each URL, as
// the scan's own requests do (httpx.Client.BrowserCredentials): headers
// added where a request has none of the name, cookies set in the browser
// for the target's site (and the hosts of) before each page, and HTTP
// authentication prompts (Basic, Digest, NTLM) answered. Only the hosts of
// says get anything: a script on a CDN, or a redirect off the site, goes
// without. site is the scan's target. session is false for isolated tabs
// (a session of their own): only --header and --cookie, then.
func (p *Pool) UseCredentials(site *url.URL, of func(u *url.URL, session bool) httpx.BrowserCredentials) {
	p.creds.mu.Lock()
	p.creds.site, p.creds.of = site, of
	p.creds.mu.Unlock()
}

// applyCredentials sets the tab up to send the pool's credentials: their
// cookies for the site, and, when there are headers or a login to give,
// requests paused so they can be added (see Tab.continueParams).
func (t *Tab) applyCredentials() error {
	site, of := t.pool.creds.get()
	if site == nil || of == nil {
		return nil
	}
	c := of(site, !t.isolated)
	if c.Cookie != "" {
		if err := t.setCookies(site, c.Cookie); err != nil {
			return err
		}
	}
	if len(c.Headers) == 0 && c.User == "" {
		return nil
	}
	t.mu.Lock()
	t.intercepting = true
	t.mu.Unlock()
	return t.enableFetch()
}

// setCookies sets a Cookie header value's cookies in the tab's browser
// context, for u's host.
func (t *Tab) setCookies(u *url.URL, header string) error {
	var params []*network.CookieParam
	for _, part := range strings.Split(header, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || name == "" {
			continue
		}
		params = append(params, &network.CookieParam{Name: name, Value: value, URL: u.Scheme + "://" + u.Host + "/"})
	}
	if len(params) == 0 {
		return nil
	}
	_, err := call(t.ctx, network.SetCookies, network.SetCookiesParams{Cookies: params})
	return err
}

// SetCookies sets a Cookie header value's cookies for u's host in the
// tab's browser context: another account's session, in an isolated tab.
func (t *Tab) SetCookies(u *url.URL, header string) error { return t.setCookies(u, header) }

// enableFetch pauses the tab's requests (for credentials, a tap, or both),
// answering HTTP authentication prompts when there are credentials.
func (t *Tab) enableFetch() error {
	t.mu.Lock()
	auth := t.intercepting
	t.mu.Unlock()
	_, err := call(t.ctx, fetch.Enable, fetch.EnableParams{HandleAuthRequests: &auth,
		Patterns: []*fetch.RequestPattern{{URLPattern: "*", RequestStage: fetch.RequestStageRequest}}})
	return err
}

// continueParams continues a paused request with the credentials for its
// URL added: each header the request lacks.
func (t *Tab) continueParams(e *fetch.EventRequestPaused) fetch.ContinueRequestParams {
	params := fetch.ContinueRequestParams{RequestID: e.RequestID}
	t.mu.Lock()
	on := t.intercepting
	t.mu.Unlock()
	_, of := t.pool.creds.get()
	if !on || of == nil || e.Request == nil {
		return params
	}
	u, err := url.Parse(e.Request.URL)
	if err != nil {
		return params
	}
	c := of(u, !t.isolated)
	if len(c.Headers) == 0 {
		return params
	}
	have := map[string]bool{}
	var headers []*fetch.HeaderEntry
	for k, v := range e.Request.Headers {
		s, _ := v.(string)
		headers = append(headers, &fetch.HeaderEntry{Name: k, Value: s})
		have[strings.ToLower(k)] = true
	}
	added := false
	for k, vs := range c.Headers {
		if have[strings.ToLower(k)] || strings.EqualFold(k, "Cookie") || len(vs) == 0 {
			continue
		}
		headers = append(headers, &fetch.HeaderEntry{Name: k, Value: strings.Join(vs, ", ")})
		added = true
	}
	if added {
		params.Headers = headers
	}
	return params
}

// credentialEvent handles the tab's paused requests (unless a tap does)
// and HTTP authentication prompts.
func (t *Tab) credentialEvent(ev any) {
	switch e := ev.(type) {
	case *fetch.EventRequestPaused:
		t.mu.Lock()
		on, tapped := t.intercepting, t.tapped
		t.mu.Unlock()
		if !on || tapped {
			return // not ours, or the tap continues it
		}
		params := t.continueParams(e)
		go func() { _, _ = call(t.ctx, fetch.ContinueRequest, params) }()
	case *fetch.EventAuthRequired:
		t.mu.Lock()
		on := t.intercepting
		t.mu.Unlock()
		if !on {
			return
		}
		resp := &fetch.AuthChallengeResponse{Response: fetch.AuthChallengeResponseResponseCancelAuth}
		if _, of := t.pool.creds.get(); of != nil && e.Request != nil && e.AuthChallenge != nil && e.AuthChallenge.Source != fetch.AuthChallengeSourceProxy {
			if u, err := url.Parse(e.Request.URL); err == nil {
				if c := of(u, !t.isolated); c.User != "" {
					resp = &fetch.AuthChallengeResponse{Response: fetch.AuthChallengeResponseResponseProvideCredentials,
						Username: c.User, Password: c.Password}
				}
			}
		}
		go func() {
			_, _ = call(t.ctx, fetch.ContinueWithAuth, fetch.ContinueWithAuthParams{RequestID: e.RequestID, AuthChallengeResponse: resp})
		}()
	}
}

// SetExtraHeaders sends headers with every request the tab makes from now
// on (a client address a proxy would add, to test a site that trusts it).
func (t *Tab) SetExtraHeaders(headers map[string]string) error {
	h := network.Headers{}
	for k, v := range headers {
		h[k] = v
	}
	_, err := call(t.ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: h})
	return err
}
