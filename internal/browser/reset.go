package browser

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/chromedp/chromedp"
)

// ResetForm describes a password-reset request form: one address or
// username to type, no password.
type ResetForm struct {
	Found   bool   `json:"found"`
	Captcha bool   `json:"captcha"`
	Name    string `json:"name"`  // the identifier input's name
	Email   bool   `json:"email"` // it asks for an email address (not a username)
	Action  string `json:"action"`
}

// findResetJS marks a reset form's identifier input (data-yawast=rsid) and
// its button (data-yawast=rssubmit). A reset form has no password input
// and one visible text or email input a person can reach (honeypots
// aside), on a page, form, or button that says it resets, recovers, or
// sends a link for a forgotten password, and not that it subscribes or
// signs in by link.
const findResetJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const trap = e => {
    if (e.closest('[aria-hidden=true]') || e.getAttribute('tabindex') === '-1') return true;
    const r = e.getBoundingClientRect();
    return r.width <= 2 || r.height <= 2 || r.right + scrollX < 0 || r.bottom + scrollY < 0;
  };
  document.querySelectorAll('[data-yawast=rsid], [data-yawast=rssubmit]').forEach(e => e.removeAttribute('data-yawast'));
  const captcha = !!document.querySelector('.g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"]');
  const words = /forgot|reset|recover|lost|trouble signing|can.t sign in|password/i;
  const notReset = /subscribe|newsletter|magic link|sign in with (a )?link|search/i;
  const btnText = b => (b.textContent || '') + ' ' + (b.value || '');
  const forms = Array.from(document.querySelectorAll('form'));
  if (!forms.length) forms.push(document.body);
  const hint = e => ((e.getAttribute('type') || '') + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
    (e.getAttribute('autocomplete') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
  const search = (f, e) => e.type === 'search' || /^(q|s|query|search|keywords?)$/i.test(e.name || '') || /search/.test(hint(e)) ||
    (f.getAttribute && (/search/i.test(f.getAttribute('action') || '') || f.getAttribute('role') === 'search')) || !!(f.closest && f.closest('[role=search]'));
  const who = e => e.type === 'email' || /e-?mail|user|login|account/.test(hint(e));
  // Forms whose input asks for an address or username first, then others.
  forms.sort((a, b) => {
    const score = f => { const t = Array.from(f.querySelectorAll('input')).filter(e => vis(e) && ['text', 'email', ''].includes(e.type)); return t.length === 1 && who(t[0]) ? 0 : 1; };
    return score(a) - score(b);
  });
  for (const f of forms) {
    const all = Array.from(f.querySelectorAll('input, textarea, select'));
    if (all.some(e => e.type === 'password' && vis(e))) continue;
    const typed = all.filter(e => vis(e) && !trap(e) && ['text', 'email', ''].includes(e.type || 'text') && e.tagName === 'INPUT' && !e.readOnly && !e.disabled);
    if (typed.length !== 1 || search(f, typed[0])) continue;
    const btns = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis);
    const said = document.title + ' ' + Array.from(document.querySelectorAll('h1, h2, h3')).map(h => h.textContent).join(' ') + ' ' +
      ((f.getAttribute && f.getAttribute('action')) || '') + ' ' + location.pathname + location.search + ' ' + btns.map(btnText).join(' ');
    if (!words.test(said) || notReset.test(btns.map(btnText).join(' '))) continue;
    const id = typed[0];
    id.setAttribute('data-yawast', 'rsid');
    const b = btns.find(x => /reset|send|recover|submit|continue|get|email|request|next/i.test(btnText(x))) || btns.find(x => (x.type || '') === 'submit') || btns[0];
    if (b) b.setAttribute('data-yawast', 'rssubmit');
    const h = ((id.getAttribute('type') || '') + ' ' + (id.name || '') + ' ' + (id.id || '') + ' ' + (id.getAttribute('placeholder') || '') + ' ' +
      (id.getAttribute('autocomplete') || '') + ' ' + (id.labels ? Array.from(id.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
    return JSON.stringify({found: true, captcha: captcha, name: id.name || id.id || '', email: /e-?mail/.test(h) && !/user ?name|login/.test(h),
      action: (f.getAttribute && f.getAttribute('action')) || location.pathname});
  }
  return JSON.stringify({found: false, captcha: captcha});
})()`

// FindReset looks for a password-reset request form on the page.
func (t *Tab) FindReset() (ResetForm, error) {
	raw, err := Evaluate[string](t, findResetJS)
	if err != nil {
		return ResetForm{}, err
	}
	var f ResetForm
	err = json.Unmarshal([]byte(raw), &f)
	return f, err
}

// ErrNoReset reports a page without a password-reset form.
var ErrNoReset = errors.New("browser: no password-reset form on the page")

// SubmitReset types identifier into the page's reset form (FindReset),
// with real key events, and presses its button. It doesn't wait for the
// page to settle: the caller may be holding the request (a Tap).
func (t *Tab) SubmitReset(ctx context.Context, identifier string) error {
	f, err := t.FindReset()
	if err != nil {
		return err
	}
	if !f.Found {
		return ErrNoReset
	}
	if f.Captcha {
		return errors.New("browser: the password-reset form has a CAPTCHA")
	}
	if _, err := Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast=rsid]'); e.focus(); e.value = ''; return true; })()`); err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
	err = chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(`[data-yawast=rsid]`), identifier))
	cancel()
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	ok, err := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=rssubmit]'); if (b) { b.click(); return true; }
  const e = document.querySelector('[data-yawast=rsid]'); if (e && e.form) { e.form.requestSubmit ? e.form.requestSubmit() : e.form.submit(); return true; } return false; })()`)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("browser: the password-reset form has no way to submit it")
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	return nil
}
