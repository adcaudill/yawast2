package browser

import (
	"context"
	"encoding/json"
	"time"
)

// SessionRows is a page's list of the account's sessions (or devices),
// with a control on each that ends it.
type SessionRows struct {
	Found bool `json:"found"`
	Rows  int  `json:"rows"`
	// Current: a row is marked as this browser's own (and isn't the one
	// marked to press).
	Current bool `json:"current"`
}

// sessionRowsJS marks, on a page about the account's sessions or devices,
// the control that ends one session: a short "Revoke", "Sign out", "Log
// out", "End session", "Terminate", "Remove", or "Disconnect" in a row that
// names a browser, a device, or an address, and isn't marked as the
// current one. Controls that end all sessions, or act on the account, are
// never marked.
const sessionRowsJS = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=sessrevoke]').forEach(e => e.removeAttribute('data-yawast'));
  const text = (document.body.innerText || '');
  if (!/session|device|signed in|logged in|where you.re|browsers?\b/i.test(text)) return JSON.stringify({found: false});
  const label = b => ((b.innerText || b.textContent || '') + ' ' + (b.value || '') + ' ' + (b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '')).replace(/\s+/g, ' ').trim();
  const ends = /^(revoke|sign ?out|log ?out|end( session)?|terminate|remove|disconnect|delete|forget)\b/i;
  const never = /\ball\b|everywhere|other|account|everyone/i;
  const device = /chrome|firefox|safari|edge|opera|headless|mozilla|linux|windows|mac ?os|os x|android|iphone|ipad|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|last (active|used|seen|accessed)|browser|device|session/i;
  const current = /\bcurrent\b|this (device|browser|session|computer)|you.re (here|using)|active now/i;
  const rowOf = c => c.closest('tr, li, [role=row], [role=listitem], .session, .device, [class*=session], [class*=device], [class*=token]') || c.parentElement;
  const rows = [];
  for (const c of document.querySelectorAll('button, a, input[type=submit], [role=button], [role=menuitem]')) {
    if (!vis(c)) continue;
    const l = label(c);
    if (l.length > 40 || !ends.test(l) || never.test(l)) continue;
    const row = rowOf(c);
    if (!row || !device.test(row.innerText || '') || rows.some(r => r.row === row)) continue;
    rows.push({row, c, cur: current.test(row.innerText || '')});
  }
  if (!rows.length) return JSON.stringify({found: false});
  const pick = rows.find(r => !r.cur);
  if (!pick) return JSON.stringify({found: false, rows: rows.length, current: true});
  pick.c.setAttribute('data-yawast', 'sessrevoke');
  return JSON.stringify({found: true, rows: rows.length, current: rows.some(r => r.cur)});
})()`

// FindSessionRows reads the page for a list of the account's sessions,
// and marks the control that ends one that isn't this browser's.
func (t *Tab) FindSessionRows() SessionRows {
	raw, err := Evaluate[string](t, sessionRowsJS)
	var s SessionRows
	if err != nil || json.Unmarshal([]byte(raw), &s) != nil {
		return SessionRows{}
	}
	return s
}

// sessionConfirmJS takes one step after a session's control was pressed:
// the password asked again (filled in: "password"), or a dialog's button
// that confirms ending it ("confirmed"); "" when there is neither. The
// button to press is marked sessrevoke.
const sessionConfirmJS = `((pw) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const label = b => ((b.innerText || b.textContent || '') + ' ' + (b.value || '')).replace(/\s+/g, ' ').trim();
  const set = (e, v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value'); if (d && d.set) d.set.call(e, v); else e.value = v;
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); };
  document.querySelectorAll('[data-yawast=sessrevoke]').forEach(e => e.removeAttribute('data-yawast'));
  const ok = /^(revoke|sign ?out|log ?out|end|terminate|remove|disconnect|delete|confirm|continue|yes|ok|submit|verify)\b/i;
  const pick = scope => Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis)
    .find(b => ok.test(label(b)) && !/cancel|close|back|\ball\b|everywhere|account/i.test(label(b)));
  // A password input the press brought (one already on the page, a
  // password change form's, isn't asking).
  const p = Array.from(document.querySelectorAll('input[type=password]')).find(e => vis(e) && !e.value && !e.hasAttribute('data-yawast-prepw'));
  if (p) {
    set(p, pw);
    const b = pick(p.form || p.closest('[role=dialog], .modal, dialog, section') || document);
    if (b) { b.setAttribute('data-yawast', 'sessrevoke'); return 'password'; }
    if (p.form) { p.form.requestSubmit ? p.form.requestSubmit() : p.form.submit(); return 'password-submitted'; }
    return '';
  }
  const dlg = Array.from(document.querySelectorAll('[role=dialog], [role=alertdialog], dialog[open], .modal.show, .modal.visible, .modal.active')).find(vis);
  if (dlg) { const b = pick(dlg); if (b) { b.setAttribute('data-yawast', 'sessrevoke'); return 'confirmed'; } }
  return '';
})`

// EndSession presses the control FindSessionRows marked (a page's
// confirm() is answered yes), then works through up to three steps: the
// password asked again, filled in, and a dialog's confirming button. It
// reports whether it pressed, and whether the password was asked.
func (t *Tab) EndSession(ctx context.Context, password string) (pressed, askedPassword bool) {
	if !t.FindSessionRows().Found {
		return false, false
	}
	_, _ = Evaluate[bool](t, `(() => { window.confirm = () => true;
  document.querySelectorAll('input[type=password]').forEach(e => e.setAttribute('data-yawast-prepw', '')); return true; })()`)
	if !t.clickMarked(ctx, "sessrevoke") {
		return false, false
	}
	pw, _ := json.Marshal(password)
	for range 3 {
		if ctx.Err() != nil {
			break
		}
		_, _ = Evaluate[bool](t, `(() => { window.confirm = () => true; return true; })()`)
		did, _ := Evaluate[string](t, sessionConfirmJS+"("+string(pw)+")")
		if did == "" {
			break
		}
		if did == "password" || did == "password-submitted" {
			askedPassword = true
		}
		if did == "password-submitted" {
			t.Settle(ctx)
			continue
		}
		if !t.clickMarked(ctx, "sessrevoke") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true, askedPassword
}
