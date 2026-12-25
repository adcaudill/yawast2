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
	Found    bool `json:"found"`    // a username (or email) input
	Password bool `json:"password"` // a password input after it
	// Form says the inputs are in an HTML <form> the browser sends (one
	// with an action or a method): a form with neither is a script's
	// (Angular's, React's), which would otherwise send a password in the
	// page's own URL.
	Form      bool   `json:"form"`
	Submit    bool   `json:"submit"`    // a submit control was found
	Email     bool   `json:"email"`     // the username input takes an email address
	UserName  string `json:"user"`      // the input's name or id
	PassName  string `json:"pass"`      // the password input's name or id
	Scripted  bool   `json:"-"`         // !Form: submitted by script
	Container string `json:"container"` // where the inputs are (for diagnostics)
	// Identifier says a page without a password input asks for a username
	// or email address alone: the first step of a sign-in that asks for
	// the password next (MantisBT; identifier-first sign-ins). SignIn says
	// the page says it signs in (its title, heading, path, form action, or
	// button), which tells that step from a newsletter's email box.
	Identifier bool `json:"identifier"`
	SignIn     bool `json:"signin"`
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
  const hintOf = e => {
    const lab = e.labels && e.labels.length ? Array.from(e.labels).map(l => l.textContent).join(' ') : '';
    return ((e.getAttribute('type') || '') + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' +
      (e.getAttribute('placeholder') || '') + ' ' + (e.getAttribute('autocomplete') || '') + ' ' +
      (e.getAttribute('aria-label') || '') + ' ' + lab).toLowerCase();
  };
  const ident = e => /user|login|e-?mail|account|ident|handle/.test(hintOf(e)) && !/search|query|filter/.test(hintOf(e)) &&
    !['q', 's'].includes((e.name || '').toLowerCase());
  let user = null;
  let identifier = false;
  if (pw) {
    for (const e of texts) { if (e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) user = e; }
  } else {
    // No password: a username step (the one input that asks for an
    // account), or a page with one text input (a reset screen).
    const ids = texts.filter(ident);
    if (ids.length === 1) { user = ids[0]; identifier = true; }
    else if (texts.length === 1) { user = texts[0]; identifier = ident(user); }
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
  const hint = hintOf(user);
  const h1 = document.querySelector('h1, h2');
  const says = (document.title + ' ' + location.pathname + ' ' + (h1 ? h1.textContent : '') + ' ' +
    (user.form ? (user.form.getAttribute('action') || '') : '') + ' ' + (pick ? (pick.textContent || '') + ' ' + (pick.value || '') : ''));
  return JSON.stringify({found: true, password: !!pw, form: !!user.form && (user.form.hasAttribute('action') || user.form.hasAttribute('method')), submit: !!pick,
    email: hint.includes('mail'), user: user.name || user.id || '', pass: pw ? (pw.name || pw.id || '') : '',
    container: scope ? scope.tagName.toLowerCase() : '', identifier: identifier && !pw,
    signin: /log ?[io]n|sign ?[io]n|auth/i.test(says)});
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
	// PasswordSent says a password was typed: on the page with the
	// username, or on the step after it. A username step that never led to
	// a password input (an unknown user) didn't sign in, whatever the page
	// shows.
	PasswordSent bool
	Steps        int // pages filled in: 1, or 2 for a username step then a password step
	// Filled are the pages filled in (each step's location): ending on
	// another says the sign-in went on (to a page that may have password
	// inputs of its own, as an account page asking for a new password).
	Filled []string
	// SignInShown says the page afterwards has exactly one visible
	// password input, as a sign-in form does (a form asking for a new
	// password has two or more): a refusal shown at another URL.
	SignInShown bool
	// AskedAgain says the page afterwards still asks to sign in (a
	// username step, or a username and a password): with the browser back
	// on a page it filled in, a refusal (MantisBT returns a wrong password
	// to its username page, where no password input is left).
	AskedAgain bool
	// FormAgain says the page afterwards has a whole sign-in form (a form
	// with one password input, and a username input or two): a refusal,
	// wherever it's shown and however many password inputs the page has
	// (Joomla shows a wrong password on its sign-in page, beside a sign-in
	// module). A form asking for a new password has two.
	FormAgain bool
	// CodeAsked says the page afterwards asks for a one-time code (a
	// second factor); CodeSent, that one was entered (SubmitCode). A page
	// asking for a code hasn't signed in, whatever else it shows.
	CodeAsked, CodeSent bool
	// KeyAsked says the page afterwards asked for a passkey or security
	// key that wasn't given (no passkey, or one it didn't know): a second
	// factor still to come.
	KeyAsked bool
	// CodeFrom is where the code step's requests start in Requests: the
	// requests before it may have been refused for want of the code
	// (Directus answers 401 until it's given).
	CodeFrom int
}

// Final returns the requests of the attempt's last step: those after the
// code, when one was entered; otherwise all.
func (a *LoginAttempt) Final() []Request {
	if a.CodeSent && a.CodeFrom <= len(a.Requests) {
		return a.Requests[a.CodeFrom:]
	}
	return a.Requests
}

// LeftSignIn reports whether the page afterwards is none of those filled
// in (compared without query or fragment).
func (a *LoginAttempt) LeftSignIn() bool {
	strip := func(s string) string {
		if u, err := url.Parse(s); err == nil {
			u.RawQuery, u.Fragment = "", ""
			return u.String()
		}
		return s
	}
	if a.Location == "" {
		return false
	}
	for _, f := range a.Filled {
		if strip(f) == strip(a.Location) {
			return false
		}
	}
	return true
}

// findPasswordJS marks the visible password input and the submit control
// near it, for the second step of a sign-in.
//
//nolint:gosec // a script that finds a password input, not a credential
const findPasswordJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast]').forEach(e => e.removeAttribute('data-yawast'));
  const pw = Array.from(document.querySelectorAll('input[type=password]')).filter(vis)[0] || null;
  if (!pw) return JSON.stringify({found: false});
  pw.setAttribute('data-yawast', 'pass');
  let scope = pw.form || pw.parentElement;
  while (scope && !scope.querySelector('button, input[type=submit], [role=button]')) scope = scope.parentElement;
  const buttons = scope ? Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis) : [];
  const pick = buttons.find(b => /log ?in|sign ?in|submit|continue|next/i.test((b.textContent || '') + ' ' + (b.value || ''))) || buttons[0];
  if (pick) pick.setAttribute('data-yawast', 'submit');
  return JSON.stringify({found: true, submit: !!pick});
})()`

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
	first, _ := Evaluate[string](t, "location.href")
	t.mu.Lock()
	t.captureDocuments = true
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureDocuments = false; t.mu.Unlock() }()

	clear := `(() => { for (const e of document.querySelectorAll('[data-yawast=user],[data-yawast=pass]')) ` + clearInput + `(e); return 0; })()`
	if _, err := Evaluate[int](t, clear); err != nil {
		return nil, err
	}
	var steps []chromedp.Action[chromedp.Void]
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
	values := []typed{{`[data-yawast=user]`, user}}
	if f.Password {
		values = append(values, typed{`[data-yawast=pass]`, pass})
	}
	if err := t.typeInto(ctx, values); err != nil {
		return nil, err
	}
	cookiesBefore, _ := Evaluate[string](t, "document.cookie")
	t.mu.Lock()
	submitted := time.Now()
	t.last = submitted // the submission's requests start after this: wait at least QuietTime
	t.mu.Unlock()
	if err := chromedp.Do(t.ctx, steps...); err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.settleAnswer(ctx, submitted)
	sent := t.Requests()
	// Nothing sent and still here: the click landed on something over the
	// button (a welcome dialog, a cookie banner: Juice Shop shows both).
	// Pressed from the page's own script, the button is pressed whatever
	// covers it.
	if here, _ := Evaluate[string](t, "location.href"); len(sent) == 0 && here == first && f.Submit {
		if _, err := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=submit]'); if (b) b.click(); return !!b; })()`); err == nil {
			t.mu.Lock()
			t.last = time.Now()
			t.mu.Unlock()
			t.settleAnswer(ctx, submitted)
			sent = t.Requests()
		}
	}
	a := &LoginAttempt{Requests: sent, PasswordSent: f.Password, Steps: 1, Filled: []string{first}}
	// A username step: the password is asked for next, on the next page or
	// shown on this one.
	if !f.Password && pass != "" {
		raw, err := Evaluate[string](t, findPasswordJS)
		var next struct{ Found, Submit bool }
		if err == nil && json.Unmarshal([]byte(raw), &next) == nil && next.Found {
			if here, err := Evaluate[string](t, "location.href"); err == nil {
				a.Filled = append(a.Filled, here)
			}
			if err := t.typeInto(ctx, []typed{{`[data-yawast=pass]`, pass}}); err != nil {
				return nil, err
			}
			var steps []chromedp.Action[chromedp.Void]
			if next.Submit {
				steps = append(steps, chromedp.Click(chromedp.CSS(`[data-yawast=submit]`)))
			} else {
				steps = append(steps, chromedp.SendKeys(chromedp.CSS(`[data-yawast=pass]`), "\r"))
			}
			t.mu.Lock()
			submitted = time.Now()
			t.last = submitted
			t.mu.Unlock()
			if err := chromedp.Do(t.ctx, steps...); err != nil {
				return nil, err
			}
			t.mu.Lock()
			t.last = time.Now()
			t.mu.Unlock()
			t.settleAnswer(ctx, submitted)
			a.Requests = append(a.Requests, t.Requests()...)
			a.PasswordSent, a.Steps = true, 2
		}
	}
	t.awaitRedirect(ctx, first, cookiesBefore)
	t.observeEnd(a)
	return a, nil
}

// typed is a value to type, and the input it's for.
type typed struct{ sel, value string }

// typeInto types each value into its input, and checks that it arrived: a
// dialog that opens over the form as it's filled takes the keys (OpenEMR's
// product registration, shown once a request says the site isn't
// registered). Then the dialog is closed, and what's missing typed again.
func (t *Tab) typeInto(ctx context.Context, values []typed) error {
	for try := 0; ; try++ {
		missing := false
		for _, v := range values {
			if try > 0 {
				if t.arrived(v) {
					continue
				}
				clear := `(() => { const e = document.querySelector(` + jsString(v.sel) + `); if (e) ` + clearInput + `(e); return 0; })()`
				if _, err := Evaluate[int](t, clear); err != nil {
					return err
				}
			}
			if err := chromedp.Do(t.ctx, chromedp.SendKeys(chromedp.CSS(v.sel), v.value)); err != nil {
				return err
			}
		}
		for _, v := range values {
			missing = missing || !t.arrived(v)
		}
		if !missing || try == 2 {
			return nil
		}
		t.dismissModals(ctx, values[0].sel)
	}
}

// arrived reports whether v's input holds what was typed, by its length: an
// input may rewrite its value, but not lose part of it. An input that's gone
// (the page moved on) isn't waited for.
func (t *Tab) arrived(v typed) bool {
	n, err := Evaluate[int](t, `(() => { const e = document.querySelector(`+jsString(v.sel)+`); return e ? (e.value || '').length : -1; })()`)
	return err != nil || n < 0 || n >= len([]rune(v.value))
}

// successWords are what a sign-in page says before it moves on by itself.
var successWords = `/\b(success(ful(ly)?)?|redirecting|welcome back|signed in|logged in)\b/i`

// awaitRedirect waits, briefly, for a page that signed in and moves on by
// itself a moment later (Wiki.js: "Login Successful! Redirecting...", a
// second after its script sets the session cookie): still on the sign-in
// page, saying it succeeded or with a new cookie from its script. Judged
// at once, its sign-in form would pass for a refusal.
func (t *Tab) awaitRedirect(ctx context.Context, first, cookiesBefore string) {
	here, _ := Evaluate[string](t, "location.href")
	if here != first {
		return
	}
	said, _ := Evaluate[bool](t, `(() => { const s = (document.body ? document.body.innerText : '').slice(0, 5000);
  return `+successWords+`.test(s) && !/\b(invalid|incorrect|wrong|failed|error)\b/i.test(s); })()`)
	cookies, _ := Evaluate[string](t, "document.cookie")
	if !said && cookies == cookiesBefore {
		return
	}
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; {
		time.Sleep(250 * time.Millisecond)
		if now, err := Evaluate[string](t, "location.href"); err != nil || now != first {
			t.mu.Lock()
			t.last = time.Now()
			t.mu.Unlock()
			t.Settle(ctx)
			return
		}
	}
}

// observeEnd records the page an attempt ended on.
func (t *Tab) observeEnd(a *LoginAttempt) {
	visible, _ := Evaluate[int](t, `Array.from(document.querySelectorAll('input[type=password]')).filter(e => e.offsetWidth || e.offsetHeight).length`)
	a.PasswordGone, a.SignInShown = visible == 0, visible == 1
	a.Location, _ = Evaluate[string](t, "location.href")
	again, err := t.FindLogin()
	a.AskedAgain = err == nil && again.Found && (again.Password || again.Identifier)
	a.FormAgain, _ = Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  return Array.from(document.querySelectorAll('form')).some(f => {
    const p = Array.from(f.querySelectorAll('input[type=password]')).filter(vis);
    const t = Array.from(f.querySelectorAll('input')).filter(e => vis(e) && ['text', 'email', ''].includes((e.getAttribute('type') || '').toLowerCase()));
    return p.length === 1 && t.length >= 1 && t.length <= 2; }); })()`)
	a.CodeAsked = t.AsksForCode()
	a.KeyAsked = t.keyAsked()
}

// SignedIn reports whether the attempt signed in, by the page it ended
// on: no password input left, or another page than those filled in that
// shows no sign-in form; and not back on a page it filled in that still
// asks to sign in, nor on one asking for a one-time code.
func (a *LoginAttempt) SignedIn() bool {
	if a.CodeAsked || a.KeyAsked || (a.AskedAgain && !a.LeftSignIn()) {
		return false
	}
	return a.PasswordGone || (a.LeftSignIn() && !a.SignInShown && !a.FormAgain)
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

// PassInterstitial presses the button a page shows before the site
// itself, asking where to open it (Mattermost's "View in Browser", over
// "View in Desktop App"), and reports whether it pressed one.
func (t *Tab) PassInterstitial(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(document.querySelectorAll('a, button, [role=button]')).filter(vis).find(e =>
    /^(view|continue|open|use)( it)? in (the |your )?(web )?browser$|^(continue to|use) the (web ?site|web app)$/i.test((e.textContent || '').replace(/\s+/g, ' ').trim()));
  if (!b) return false; b.setAttribute('data-yawast', 'interstitial'); return true; })()`)
	return ok && t.clickMarked(ctx, "interstitial")
}

// PressLoginControl presses the page's control that opens a sign-in form
// on the same page (Flarum's "Log In" button, which opens a dialog; a
// link to a fragment of the page): true if it pressed one.
func (t *Tab) PressLoginControl(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=logingo]').forEach(e => e.removeAttribute('data-yawast'));
  const e = Array.from(document.querySelectorAll('button, [role=button], a')).filter(vis).find(e => {
    if (!/^\s*(log ?in|sign ?in)\s*$/i.test(e.textContent || '')) return false;
    if (e.tagName !== 'A') return true;
    const h = (e.getAttribute('href') || '').trim();
    return h === '' || h.startsWith('#') || h.startsWith('javascript:');
  });
  if (!e) return false; e.setAttribute('data-yawast', 'logingo'); return true; })()`)
	if !ok || !t.clickMarked(ctx, "logingo") {
		return false
	}
	time.Sleep(500 * time.Millisecond) // a dialog drawn by the page's script
	return true
}
