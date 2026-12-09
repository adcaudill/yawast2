package browser

import (
	"context"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

// ClearCookies removes every cookie in the browser (all tabs share them).
func (t *Tab) ClearCookies() error {
	_, err := chromedp.Call(t.ctx, network.ClearBrowserCookies, cdp.Empty{})
	return err
}

// findSignOut marks the page's sign-out control (a link, button, or menu
// item whose text, label, or URL says sign out, log out, or log off) with
// data-yawast=signout, and describes it, or returns "". Hidden controls
// count: sign-out links often sit in closed menus.
const findSignOut = `(() => {
  const words = /\b(?:log|sign)[\s_-]*(?:out|off)\b/i;
  const url = /(?:log|sign)[_-]?(?:out|off)/i;
  for (const el of document.querySelectorAll('a[href], button, input[type=submit], input[type=button], [role=button], [role=menuitem]')) {
    const text = [el.innerText, el.value, el.getAttribute('aria-label'), el.getAttribute('title')].filter(Boolean).join(' ');
    const href = el.getAttribute('href') || (el.form && el.form.getAttribute('action')) || '';
    if (words.test(text) || url.test(href)) {
      el.setAttribute('data-yawast', 'signout');
      return (el.tagName.toLowerCase() + ' "' + text.trim().slice(0, 40) + '"' + (href ? ' ' + href : '')).trim();
    }
  }
  return '';
})()`

// SignOut is what clicking a sign-out control did.
type SignOut struct {
	Control  string    // the control clicked, described
	Requests []Request // the requests it made, navigations included
	Location string    // the page afterwards
}

// ClickSignOut finds the current page's sign-out control and clicks it,
// waiting for the page to settle. It returns nil when there is none.
func (t *Tab) ClickSignOut(ctx context.Context) (*SignOut, error) {
	control, err := Evaluate[string](t, findSignOut)
	if err != nil || control == "" {
		return nil, err
	}
	t.Requests() // only what the click sends
	t.mu.Lock()
	t.captureNavigation = true
	t.last = time.Now()
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureNavigation = false; t.mu.Unlock() }()
	if t.pool.cfg.Account != nil {
		if err := t.pool.cfg.Account(ctx); err != nil {
			return nil, err
		}
	}
	// A script click works on hidden controls, and runs the page's own
	// handlers (a fetch, a form submission, a framework's link method).
	if _, err := Evaluate[bool](t, `(() => { document.querySelector('[data-yawast=signout]').click(); return true; })()`); err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	out := &SignOut{Control: control, Requests: t.Requests()}
	out.Location, _ = Evaluate[string](t, "location.href")
	return out, nil
}

// ExportCookies returns the cookies of the tab's browser context, to set
// in another (ImportCookies).
func (t *Tab) ExportCookies() ([]*network.CookieParam, error) {
	res, err := chromedp.CallBrowser(t.ctx, storage.GetCookies,
		storage.GetCookiesParams{BrowserContextID: chromedp.FromContext(t.ctx).BrowserContextID})
	if err != nil {
		return nil, err
	}
	out := make([]*network.CookieParam, 0, len(res.Cookies))
	for _, c := range res.Cookies {
		p := &network.CookieParam{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure,
			HTTPOnly: c.HTTPOnly, SameSite: c.SameSite}
		if !c.Session && c.Expires > 0 {
			p.Expires = cdp.TimeSinceEpoch(c.Expires)
		}
		out = append(out, p)
	}
	return out, nil
}

// ImportCookies sets cookies in the tab's browser context, replacing those
// of the same name, domain, and path.
func (t *Tab) ImportCookies(cookies []*network.CookieParam) error {
	if len(cookies) == 0 {
		return nil
	}
	_, err := chromedp.CallBrowser(t.ctx, storage.SetCookies,
		storage.SetCookiesParams{Cookies: cookies, BrowserContextID: chromedp.FromContext(t.ctx).BrowserContextID})
	return err
}
