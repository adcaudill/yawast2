package browser

import (
	"context"
	"encoding/json"

	"github.com/chromedp/cdproto/network"
)

// visJS defines vis (can the element be seen) and text (what a control
// says, in its text, value, label, and title) for the scripts below.
const visJS = `const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const text = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();`

// ResponseBody returns the body of the answer to a request the tab made,
// or "" when the browser no longer has it (the page has gone on).
func (t *Tab) ResponseBody(r Request) string {
	if r.id == "" {
		return ""
	}
	res, err := call(t.ctx, network.GetResponseBody, network.GetResponseBodyParams{RequestID: r.id})
	if err != nil {
		return ""
	}
	return string(res.Body)
}

// TrustDevice ticks a code prompt's "Remember this device" (trust this
// browser, don't ask again for 30 days), and reports whether it has one.
func (t *Tab) TrustDevice() bool {
	ok, _ := Evaluate[bool](t, `(() => { `+visJS+`
  const trust = /(trust|remember|recogni[sz]e)[^.]{0,30}(device|browser|computer|machine|me\b|\d+ days)|(don.?t|do not|skip|never)[^.]{0,30}(ask|require|prompt|code|verification)/i;
  const hint = /trust|remember|skip.?(2fa|mfa|otp)/i;
  const label = e => (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '') + ' ' + (e.getAttribute('aria-label') || '');
  const e = Array.from(document.querySelectorAll('input[type=checkbox], [role=checkbox]')).find(e =>
    (vis(e) || (e.labels && Array.from(e.labels).some(vis))) && (trust.test(label(e)) || hint.test((e.name || '') + ' ' + (e.id || ''))));
  if (!e) return false;
  if (e.checked !== true && e.getAttribute('aria-checked') !== 'true') e.click();
  return true; })()`)
	return ok
}

// ResendCode presses a code prompt's control that sends another code, and
// reports whether it has one.
func (t *Tab) ResendCode(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { `+visJS+`
  document.querySelectorAll('[data-yawast=resend]').forEach(e => e.removeAttribute('data-yawast'));
  const e = Array.from(document.querySelectorAll('button, a, input[type=submit], input[type=button], [role=button]')).filter(vis).find(e =>
    /\bre-?send\b|send (it |the code |a (new )?code |me )?(again|another)|(new|another) code|didn.?t (get|receive)/i.test(text(e)) && text(e).length < 80);
  if (!e) return false; e.setAttribute('data-yawast', 'resend'); return true; })()`)
	return ok && t.clickMarked(ctx, "resend")
}

// AnswerReauth fills in what a page asks for before it changes a second
// factor: password in its empty password inputs, code in a code input, and
// presses the button that goes on. It reports whether the page asked.
func (t *Tab) AnswerReauth(ctx context.Context, password, code string) bool {
	pw, _ := json.Marshal(password)
	c, _ := json.Marshal(code)
	ok, _ := Evaluate[bool](t, `((password, code) => { `+visJS+`
  document.querySelectorAll('[data-yawast=reauth]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  // The form of the control that was to be pressed, when that asks; else
  // whatever the page asks for now.
  const asks = e => vis(e) && !e.value && (e.type === 'password' || e.getAttribute('autocomplete') === 'one-time-code');
  const marked = document.querySelector('[data-yawast=totpoff]');
  const own = marked && marked.form && Array.from(marked.form.querySelectorAll('input')).some(asks) ? marked.form : document;
  const empty = Array.from(own.querySelectorAll('input')).filter(e => vis(e) && !e.value);
  const pw = empty.filter(e => e.type === 'password');
  const cs = empty.filter(e => e.type !== 'password' && (e.getAttribute('autocomplete') === 'one-time-code' ||
    /otp|totp|code|token|passcode/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || ''))));
  const set = (e, v) => { e.focus(); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, v);
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); };
  pw.forEach(e => set(e, password)); cs.forEach(e => set(e, code));
  const first = pw[0] || cs[0];
  if (!first) return false;
  let scope = first.form || first.parentElement;
  while (scope && !scope.querySelector('button, input[type=submit], [role=button]')) scope = scope.parentElement;
  const bs = scope ? Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(e => vis(e) && !/cancel|back|close/i.test(text(e))) : [];
  const b = bs.find(e => /disable|remove|turn off|deactivate|delete|confirm|continue|verify|submit|ok/i.test(text(e))) || bs[0];
  if (!b) return false;
  b.setAttribute('data-yawast', 'reauth'); return true; })(`+string(pw)+`, `+string(c)+`)`)
	return ok && t.clickMarked(ctx, "reauth")
}

// RenewRecovery presses a settings page's control that makes new recovery
// codes in place of the ones it gave ("Generate new recovery codes"),
// answers a password or code step, and returns the codes shown, or none.
func (t *Tab) RenewRecovery(ctx context.Context, password string, code func(context.Context) (string, error)) []string {
	ok, _ := Evaluate[bool](t, `(() => { `+visJS+`
  document.querySelectorAll('[data-yawast=renew]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  const rec = /backup.?codes?|recovery.?codes?|scratch|emergency codes?/i;
  const section = e => { for (let p = e.parentElement, k = 0; p && k < 6; p = p.parentElement, k++) { const t = (p.innerText || '').trim(); if (t.length > text(e).length + 5) return t.slice(0, 200); } return ''; };
  const all = Array.from(document.querySelectorAll('button, a, input[type=submit], [role=button]')).filter(vis);
  const named = e => rec.test(text(e) + ' ' + (e.getAttribute('href') || '') + ' ' + (e.form ? e.form.getAttribute('action') || '' : ''));
  const e = all.find(e => /re-?generate|\bnew\b|reset|replace/i.test(text(e)) && (named(e) || rec.test(section(e)))) ||
    all.find(e => /generate|create/i.test(text(e)) && named(e));
  if (!e) return false; e.setAttribute('data-yawast', 'renew'); return true; })()`)
	if !ok || !t.clickMarked(ctx, "renew") {
		return nil
	}
	s, err := t.FindTOTPSetup()
	if err == nil && len(s.Recovery) == 0 && (s.Code || s.Password) {
		c := ""
		if s.Code {
			if c, err = code(ctx); err != nil {
				return nil
			}
		}
		if !t.AnswerReauth(ctx, password, c) {
			return nil
		}
		s, err = t.FindTOTPSetup()
	}
	if err != nil {
		return nil
	}
	return s.Recovery
}
