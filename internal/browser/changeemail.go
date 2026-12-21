package browser

import (
	"context"
	"encoding/json"
)

// emailField marks the page's input that holds the account's address
// (old), visible and editable, and the button that saves its form.
const emailField = `((old) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=emailfield], [data-yawast=emailsave]').forEach(e => e.removeAttribute('data-yawast'));
  const e = Array.from(document.querySelectorAll('input')).filter(vis).find(e => !e.readOnly && !e.disabled &&
    ['email', 'text', ''].includes(e.type) && (e.value || '').trim().toLowerCase() === old.toLowerCase());
  if (!e) return false;
  e.setAttribute('data-yawast', 'emailfield');
  const scope = e.form || e.closest('section, fieldset, [role=dialog], div') || document;
  const label = b => ((b.textContent || '') + ' ' + (b.value || '')).replace(/\s+/g, ' ').trim();
  const b = Array.from(scope.querySelectorAll('button, input[type=submit]')).filter(vis).find(b =>
    /^(save|update|change|submit|apply)\b|save (changes|profile|email)|update (profile|account|email)|change e-?mail/i.test(label(b)) && !/cancel|delete|remove|password/i.test(label(b)));
  if (b) b.setAttribute('data-yawast', 'emailsave');
  return true; })`

// FindEmailField says whether the page has an editable input holding the
// account's address (and a way to save it).
func (t *Tab) FindEmailField(old string) bool {
	o, _ := json.Marshal(old)
	ok, _ := Evaluate[bool](t, emailField+"("+string(o)+")")
	return ok
}

// OpenEmailChange presses the page's "Change email" control, a button or
// link that opens the form for it (Flarum's settings, a dialog), and
// reports whether there was one. It isn't a save button: no input holds
// the address yet.
func (t *Tab) OpenEmailChange(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const label = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '')).replace(/\s+/g, ' ').trim();
  const b = Array.from(document.querySelectorAll('button, a, [role=button]')).filter(vis).find(e =>
    /^(change|edit|update) (your )?(e-?mail|e-?mail address|address)$/i.test(label(e)));
  if (!b) return false;
  b.setAttribute('data-yawast', 'openemail'); return true; })()`)
	if !ok || !t.clickMarked(ctx, "openemail") {
		return false
	}
	t.Settle(ctx)
	return true
}

// ChangeEmail replaces the account's address (old) with addr in the
// input FindEmailField found, gives the current password if the form asks
// for it (an empty password input in the same form), and saves. It
// reports whether it submitted.
func (t *Tab) ChangeEmail(ctx context.Context, old, addr, password string) bool {
	if !t.FindEmailField(old) {
		return false
	}
	a, _ := json.Marshal(addr)
	pw, _ := json.Marshal(password)
	ok, _ := Evaluate[bool](t, `((addr, pw) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const set = (e, v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value'); if (d && d.set) d.set.call(e, v); else e.value = v;
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); };
  const e = document.querySelector('[data-yawast=emailfield]'); if (!e) return false;
  set(e, addr);
  // A second input asking for the new address again.
  const scope = e.form || document;
  for (const x of Array.from(scope.querySelectorAll('input')).filter(vis)) {
    if (x === e) continue;
    if (x.type === 'password' && !x.value) set(x, pw);
    else if ((x.type === 'email' || /e-?mail/i.test((x.name || '') + ' ' + (x.id || ''))) && /confirm|again|repeat|verify/i.test((x.name || '') + ' ' + (x.id || '') + ' ' + (x.placeholder || '')) && !x.value) set(x, addr);
  }
  const b = document.querySelector('[data-yawast=emailsave]');
  if (b) { b.setAttribute('data-yawast', 'acctdel'); return true; }
  if (e.form) { e.setAttribute('data-yawast-submit', ''); return true; }
  return false; })(`+string(a)+", "+string(pw)+")")
	if !ok {
		return false
	}
	if t.clickMarked(ctx, "acctdel") {
		return true
	}
	_, _ = Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast-submit]'); if (!e || !e.form) return false;
  e.form.requestSubmit ? e.form.requestSubmit() : e.form.submit(); return true; })()`)
	t.Settle(ctx)
	return true
}
