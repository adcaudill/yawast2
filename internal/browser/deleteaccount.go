package browser

import (
	"context"
	"encoding/json"
	"time"
)

// deleteControl marks the page's control that deletes (closes, cancels,
// deactivates) the signed-in account: by its text, or, for a button that
// says only "Delete" or "Confirm deletion" (Gitea's), by its link's or
// form's address, or the heading it's under ("Delete your account").
// (A control's text: a button's value is the data it sends, not its
// label: Joomla's "Cancel" sends task=profile.cancel.)
const deleteControl = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  const text = e => ((e.textContent || '') + ' ' + (e.tagName === 'INPUT' ? e.value || '' : '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const del = /\b(delete|close|cancel|deactivate|remove|terminate|erase)\b[^.]{0,20}\b(account|profile)\b|\baccount\b[^.]{0,12}\b(deletion|closure|removal)\b/i;
  const addr = e => ((e.getAttribute('href') || '') + ' ' + (e.form ? e.form.getAttribute('action') || '' : '')).replace(/[-_/.]/g, ' ');
  const delAddr = /\b(delete|close|deactivate|remove|cancel)\b.{0,20}\b(account|profile|user|me)\b|\b(account|profile|user)\b.{0,20}\b(delete|close|deactivate|remove|destroy)\b/i;
  // The last heading before e in the page.
  const heading = e => { let h = ''; for (const x of document.querySelectorAll('h1, h2, h3, h4, h5, h6, legend, [role=heading]')) {
    if (x.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING) h = x.textContent; else break; } return h.replace(/\s+/g, ' ').trim(); };
  // Not a bare "Cancel" or "Close": those stop editing, or shut a dialog
  // (Joomla's profile editor's "Cancel"), whatever the page is about.
  const bare = /^(confirm |yes,? )?(delete|deletion|deactivate|remove|terminate)\b/i;
  // Not an article about it (how-to-delete-your-account), nor another
  // account's control in an administration list.
  const ok = e => text(e).length < 60 && !/\bhow\b|\?/i.test(text(e));
  const all = Array.from(document.querySelectorAll('button, a, input[type=submit], input[type=button], [role=button]')).filter(vis).filter(ok);
  const e = all.find(e => del.test(text(e))) || all.find(e => bare.test(text(e)) && (delAddr.test(addr(e)) || del.test(heading(e))));
  if (!e) return false;
  e.setAttribute('data-yawast', 'acctdel');
  return true; })()`

// deleteConfirm fills a confirmation step (the password again, a phrase
// to type, the address or username, a box to tick) and marks the button
// that confirms; it returns what it did, or "" when the page asks nothing.
// With pre, it fills only the form of the control FindDeleteAccount
// marked (its fields sent with it), and leaves the mark. With start (an
// address), only a dialog, or a page other than start (a confirmation
// page), is acted on: never the form the action was pressed on (a user's
// edit page, whose password fields set a new one).
const deleteConfirm = `((pw, email, user, pre, start) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const ctl = document.querySelector('[data-yawast=acctdel]');
  const dialog = Array.from(document.querySelectorAll('dialog[open], [role=dialog], [role=alertdialog], .modal')).filter(vis).pop();
  if (start && !dialog && location.href === start) return '';
  // Another page, after an administrator's action: only one that asks to
  // confirm it (not the list a save returned to, with its search box).
  const said = (document.body ? document.body.innerText : '') + ' ' +
    Array.from(document.querySelectorAll('button, input[type=submit], input[type=button]')).filter(vis).map(e => (e.textContent || '') + ' ' + (e.value || '')).join(' ');
  if (start && !dialog && !/are you sure|confirm|can.?not be undone|permanent|really|irreversible/i.test(said)) return '';
  const root = pre ? (ctl && ctl.form) : (dialog || document);
  if (!root) return '';
  if (!pre) document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  const set = (e, v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value'); if (d && d.set) d.set.call(e, v); else e.value = v;
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); };
  const around = e => { let s = (e.labels ? Array.from(e.labels).map(l => l.innerText).join(' ') : '') + ' ' + (e.placeholder || '') + ' ' + (e.getAttribute('aria-label') || '');
    for (let p = e.parentElement, k = 0; p && k < 4; p = p.parentElement, k++) { s += ' ' + (p.innerText || '').slice(0, 300); } return s; };
  const did = [];
  for (const e of Array.from(root.querySelectorAll('input, textarea')).filter(vis)) {
    if (e.type === 'password' && !e.value) { set(e, pw); did.push('password'); continue; }
    if (e.type === 'checkbox') { if (!e.checked && (e.required || /understand|confirm|permanent|irreversible|sure|agree|acknowledge/i.test(around(e)))) { e.click(); did.push('ticked'); } continue; }
    if (!['text', 'email', '', 'search'].includes(e.type) || e.value) continue;
    const ctx = around(e);
    const m = ctx.match(/\btype\s+(?:in\s+)?["'“‘]?([A-Za-z0-9][\w .@-]{1,60}?)["'”’]?\s+(?:to|below|in|into|here|and)\b/i) ||
      ctx.match(/\btype\s+["'“‘]([^"'”’]{2,60})["'”’]/i);
    if (m && /e-?mail/i.test(m[1])) { set(e, email); did.push('email'); }
    else if (m && /user ?name/i.test(m[1])) { set(e, user || email); did.push('username'); }
    else if (m) { set(e, m[1].trim()); did.push('phrase'); }
    else if (e.type === 'email' || /e-?mail/i.test(ctx)) { set(e, email); did.push('email'); }
    else if (/user ?name/i.test(ctx)) { set(e, user || email); did.push('username'); }
  }
  if (pre) return did.join(',');
  const label = e => ((e.textContent || '') + ' ' + (e.value || '')).replace(/\s+/g, ' ').trim();
  // Never the same control twice: a toggle (Keycloak's "Delete account"
  // section) would only fold away what it showed.
  const b = Array.from(root.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis).find(e =>
    !e.hasAttribute('data-yawast-pressed') && !/^(cancel|no|keep|back|go back|never ?mind)\b/i.test(label(e)) &&
    (/^(yes|confirm|delete|close|cancel my account|cancel account|deactivate|permanently|remove|continue|i understand|ok|submit|erase|terminate|revoke|lock|block|suspend|disable)\b/i.test(label(e)) ||
     // Signing in again first (Keycloak's "re-authenticate to continue").
     (did.includes('password') && /^(sign ?in|log ?in|verify|authenticate|next)\b/i.test(label(e)))));
  if (!b) return did.length ? did.join(',') : '';
  b.setAttribute('data-yawast', 'acctdel');
  did.push('confirm');
  return did.join(','); })`

// FindDeleteAccount says whether the page has a control that deletes the
// signed-in account (and marks it for DeleteAccount).
func (t *Tab) FindDeleteAccount() bool {
	ok, _ := Evaluate[bool](t, deleteControl)
	return ok
}

// DeleteAccount presses the control FindDeleteAccount found, then works
// through up to four confirmation steps: an "are you sure?" dialog
// (accepted), the password asked again, a phrase to type ("type DELETE";
// the address or the username), a box to tick, and the button that
// confirms. It returns the steps it took ("pressed", "password", ...), or
// nil when there was no control to press.
func (t *Tab) DeleteAccount(ctx context.Context, password string, id Identity) []string {
	if !t.FindDeleteAccount() {
		return nil
	}
	pw, _ := json.Marshal(password)
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	args := "(" + string(pw) + ", " + string(email) + ", " + string(user)
	steps := []string{"pressed"}
	// The control's own form's fields first: pressing it sends them.
	if did, _ := Evaluate[string](t, deleteConfirm+args+", true, '')"); did != "" {
		steps = []string{did, "pressed"}
	}
	if !t.clickMarked(ctx, "acctdel") {
		return nil
	}
	return append(steps, t.confirmSteps(ctx, args, "")...)
}

// confirmSteps works through up to four confirmation steps after a
// control was pressed (deleteConfirm, with args its first three, and
// start, if given, the page it was pressed on), and returns what each
// did.
func (t *Tab) confirmSteps(ctx context.Context, args, start string) []string {
	st, _ := json.Marshal(start)
	var steps []string
	for range 4 {
		if ctx.Err() != nil {
			break
		}
		did, _ := Evaluate[string](t, deleteConfirm+args+", false, "+string(st)+")")
		if did == "" {
			break
		}
		loc, _ := Evaluate[string](t, "location.href")
		steps = append(steps, did+" at "+loc)
		if !t.clickMarked(ctx, "acctdel") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return steps
}
