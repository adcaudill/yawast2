package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

// LoginFields describes the credential inputs on the current page.
type LoginFields struct {
	Found     bool   `json:"found"`     // a username (or email) input
	Password  bool   `json:"password"`  // a password input after it
	Form      bool   `json:"form"`      // inside an HTML <form>
	Submit    bool   `json:"submit"`    // a submit control was found
	Email     bool   `json:"email"`     // the username input takes an email address
	UserName  string `json:"user"`      // the input's name or id
	PassName  string `json:"pass"`      // the password input's name or id
	Scripted  bool   `json:"-"`         // !Form: submitted by script
	Container string `json:"container"` // where the inputs are (for diagnostics)
}

// findLoginJS marks the credential inputs and submit control with
// data-yawast attributes and describes them. The username input is the last
// visible text or email input before the (first visible) password input; on
// a page without one (a reset screen), the only visible text input. The
// submit control is a button in the nearest element holding both inputs,
// preferring sign-in wording.
const findLoginJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast]').forEach(e => e.removeAttribute('data-yawast'));
  const pw = Array.from(document.querySelectorAll('input[type=password]')).filter(vis)[0] || null;
  const texts = Array.from(document.querySelectorAll('input')).filter(e => vis(e) &&
    ['text', 'email', 'tel', ''].includes((e.getAttribute('type') || '').toLowerCase()));
  let user = null;
  if (pw) {
    for (const e of texts) { if (e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) user = e; }
  } else if (texts.length === 1) {
    user = texts[0];
  }
  if (!user) return JSON.stringify({found: false});
  user.setAttribute('data-yawast', 'user');
  if (pw) pw.setAttribute('data-yawast', 'pass');
  let scope = user.form || null;
  if (!scope) {
    scope = user.parentElement;
    while (scope && ((pw && !scope.contains(pw)) || !scope.querySelector('button, input[type=submit], [role=button]'))) scope = scope.parentElement;
  }
  const buttons = scope ? Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis) : [];
  const words = /log ?in|sign ?in|submit|continue|next|reset|send|recover/i;
  const pick = buttons.find(b => words.test((b.textContent || '') + ' ' + (b.value || ''))) || buttons[0];
  if (pick) pick.setAttribute('data-yawast', 'submit');
  const hint = ((user.getAttribute('type') || '') + ' ' + (user.name || '') + ' ' + (user.id || '') + ' ' +
    (user.getAttribute('placeholder') || '') + ' ' + (user.getAttribute('autocomplete') || '')).toLowerCase();
  return JSON.stringify({found: true, password: !!pw, form: !!user.form, submit: !!pick,
    email: hint.includes('mail'), user: user.name || user.id || '', pass: pw ? (pw.name || pw.id || '') : '',
    container: scope ? scope.tagName.toLowerCase() : ''});
})()`

// FindLogin looks for credential inputs on the current page.
func (t *Tab) FindLogin() (LoginFields, error) {
	raw, err := Evaluate[string](t, findLoginJS)
	if err != nil {
		return LoginFields{}, err
	}
	var f LoginFields
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		return LoginFields{}, err
	}
	f.Scripted = f.Found && !f.Form
	return f, nil
}

// LoginAttempt is what submitting credentials did.
type LoginAttempt struct {
	Requests     []Request // the requests the submission made (XHR, fetch, or the form's navigation)
	PasswordGone bool      // no password input remains on the page
	Location     string    // the page afterwards
}

// ErrNoLogin reports a page without credential inputs (see FindLogin).
var ErrNoLogin = errors.New("browser: no login inputs on the page")

// SubmitLogin types user (and pass, if the page has a password input) into
// the inputs FindLogin marked, with real key events, submits them (the
// submit control, or Enter), and waits for the page to settle. Requests
// captured before the call are discarded.
func (t *Tab) SubmitLogin(ctx context.Context, user, pass string) (*LoginAttempt, error) {
	f, err := t.FindLogin()
	if err != nil {
		return nil, err
	}
	if !f.Found {
		return nil, ErrNoLogin
	}
	t.Requests() // only what the submission sends
	t.mu.Lock()
	t.captureDocuments = true
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureDocuments = false; t.mu.Unlock() }()

	clear := `(() => { for (const e of document.querySelectorAll('[data-yawast=user],[data-yawast=pass]')) e.value = ''; return 0; })()`
	if _, err := Evaluate[int](t, clear); err != nil {
		return nil, err
	}
	steps := []chromedp.Action[chromedp.Void]{chromedp.SendKeys(chromedp.CSS(`[data-yawast=user]`), user)}
	if f.Password {
		steps = append(steps, chromedp.SendKeys(chromedp.CSS(`[data-yawast=pass]`), pass))
	}
	last := `[data-yawast=user]`
	if f.Password {
		last = `[data-yawast=pass]`
	}
	if f.Submit {
		steps = append(steps, chromedp.Click(chromedp.CSS(`[data-yawast=submit]`)))
	} else {
		steps = append(steps, chromedp.SendKeys(chromedp.CSS(last), "\r"))
	}
	if t.pool.cfg.Account != nil {
		if err := t.pool.cfg.Account(ctx); err != nil {
			return nil, err
		}
	}
	t.mu.Lock()
	t.last = time.Now() // the submission's requests start after this: wait at least QuietTime
	t.mu.Unlock()
	if err := chromedp.Do(t.ctx, steps...); err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	a := &LoginAttempt{Requests: t.Requests()}
	a.PasswordGone, _ = Evaluate[bool](t, `!Array.from(document.querySelectorAll('input[type=password]')).some(e => e.offsetWidth || e.offsetHeight)`)
	a.Location, _ = Evaluate[string](t, "location.href")
	return a, nil
}

// Cookies returns the browser's cookies for u's host, as a Cookie header
// value, whatever their path: the scan sends one Cookie header everywhere,
// and a session cookie scoped to a path (WordPress's, Path=/wp-admin) must
// reach that path. One value per name, the most specific path's; Secure
// cookies only over HTTPS (or to this machine), as the browser sends them.
func (t *Tab) Cookies(u *url.URL) (string, []string, error) {
	res, err := chromedp.CallBrowser(t.ctx, storage.GetCookies,
		storage.GetCookiesParams{BrowserContextID: chromedp.FromContext(t.ctx).BrowserContextID})
	if err != nil {
		return "", nil, err
	}
	return cookieHeader(u, res.Cookies)
}

// cookieHeader picks, from all of a browser's cookies, those u's host gets.
func cookieHeader(u *url.URL, all []*network.Cookie) (string, []string, error) {
	host := strings.ToLower(u.Hostname())
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	cookies := slices.Clone(all)
	sort.SliceStable(cookies, func(i, j int) bool { return len(cookies[i].Path) > len(cookies[j].Path) })
	seen := map[string]bool{}
	var parts, names []string
	for _, c := range cookies {
		d := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		if (host != d && !strings.HasSuffix(host, "."+d)) || seen[c.Name] || (c.Secure && u.Scheme != "https" && !local) {
			continue
		}
		seen[c.Name] = true
		parts = append(parts, c.Name+"="+c.Value)
		names = append(names, c.Name)
	}
	return strings.Join(parts, "; "), names, nil
}
