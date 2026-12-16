package browser

import (
	"context"
	"strconv"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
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

// findMenus marks the page's visible controls that may open a menu holding
// the sign-out control, most likely first (data-yawast-menu=0, 1, ...), and
// returns how many. Controls named like the account's (account, profile,
// user, avatar) rank first, then those that say they open a menu
// (aria-haspopup menu or true, aria-expanded=false, a details summary)
// above those that open a dialog, which can stay open and cover the page;
// buttons holding only a picture (an avatar) a little higher. Nothing named
// like harm (delete, remove, archive, leave), and no submit buttons.
const findMenus = `(() => {
  const vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const account = /account|profile|user|avatar|\bme\b|person|\bmy\s/i;
  const generic = /menu|more|options|dropdown|toggle|settings/i;
  const harm = /delete|remove|destroy|archive|leave|deactivate|close account|unsubscribe/i;
  document.querySelectorAll('[data-yawast-menu]').forEach(e => e.removeAttribute('data-yawast-menu'));
  const seen = new Set(), out = [];
  for (const el of document.querySelectorAll('button, [role=button], summary, [aria-haspopup], [aria-expanded], a:not([href]), a[href="#"]')) {
    if (seen.has(el) || !vis(el) || (el.type === 'submit' && el.form)) continue;
    seen.add(el);
    const cls = typeof el.className === 'string' ? el.className : '';
    const label = [el.innerText, el.getAttribute('aria-label'), el.getAttribute('title'), el.id, cls, el.getAttribute('data-testid')].filter(Boolean).join(' ');
    if (harm.test(label)) continue;
    const popup = (el.getAttribute('aria-haspopup') || '').toLowerCase();
    // A menu, not a dialog: a modal can stay open and cover the rest.
    const menu = popup === 'true' || popup === 'menu' || popup === 'listbox' || el.tagName === 'SUMMARY' ||
      (!popup && el.getAttribute('aria-expanded') === 'false');
    const picture = !(el.innerText || '').trim() && el.querySelector('img, svg, [style*="background-image"]');
    const score = (menu ? 2 : popup ? 1 : 0) + (account.test(label) ? 3 : generic.test(label) ? 1 : 0) + (picture ? 1 : 0);
    if (score >= 2) out.push([score, el]);
  }
  out.sort((a, b) => b[0] - a[0]);
  out.slice(0, 8).forEach(([, el], i) => el.setAttribute('data-yawast-menu', String(i)));
  return Math.min(out.length, 8);
})()`

// openMenusForSignOut opens the page's likely menus one at a time (a real
// click: menus that open on pointer events open too), looking for the
// sign-out control in each once it's drawn (React and other frameworks add
// a menu's items only when it opens), and closes each that hasn't one
// (Escape). It returns the control found, described, or "".
func (t *Tab) openMenusForSignOut(ctx context.Context) string {
	n, err := Evaluate[int](t, findMenus)
	if err != nil {
		return ""
	}
	for i := range n {
		if ctx.Err() != nil {
			return ""
		}
		sel := `[data-yawast-menu="` + strconv.Itoa(i) + `"]`
		cctx, cancel := context.WithTimeout(t.ctx, 3*time.Second)
		err := chromedp.Do(cctx, chromedp.Click(chromedp.CSS(sel)))
		cancel()
		if err != nil {
			continue
		}
		t.Settle(ctx)
		// A menu animates in, and draws its items as it does.
		for wait := 0; wait < 6; wait++ {
			if control, err := Evaluate[string](t, findSignOut); err == nil && control != "" {
				return control
			}
			select {
			case <-ctx.Done():
				return ""
			case <-time.After(250 * time.Millisecond):
			}
		}
		_ = chromedp.Do(t.ctx, chromedp.KeyEvent(kb.Escape))
	}
	return ""
}

// SignOut is what clicking a sign-out control did.
type SignOut struct {
	Control  string    // the control clicked, described
	Requests []Request // the requests it made, navigations included
	Location string    // the page afterwards
}

// ClickSignOut finds the current page's sign-out control and clicks it,
// waiting for the page to settle. A control in a menu not drawn yet is
// found by opening the page's likely menus (openMenusForSignOut). It
// returns nil when there is none.
func (t *Tab) ClickSignOut(ctx context.Context) (*SignOut, error) {
	control, err := Evaluate[string](t, findSignOut)
	if err != nil {
		return nil, err
	}
	if control == "" {
		if control = t.openMenusForSignOut(ctx); control == "" {
			return nil, nil
		}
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
