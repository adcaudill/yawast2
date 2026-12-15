package browser

import (
	"context"
	"encoding/json"
	"time"

	"github.com/chromedp/chromedp"
)

// PasswordChange is a form on the page that changes the signed-in
// account's password.
type PasswordChange struct {
	Found bool `json:"found"`
	// Current: the form asks for the current password.
	Current bool `json:"current"`
	// EndsOthers: it offers to sign out the account's other sessions (a
	// checkbox, or a note that it will).
	EndsOthers bool `json:"endsOthers"`
}

// otherSessionsWords are what an offer (or a promise) to end the account's
// other sessions on a password change says.
const otherSessionsWords = `/(sign|log)(ged)? ?(me )?out (of |from )?(all )?(my )?other (sessions|devices|browsers|clients)|other (sessions|devices|browsers) (will be|are) (signed|logged) out|(end|revoke|terminate|close|invalidate) (all )?(my )?other (sessions|devices)|(sign|log) out everywhere|log ?out (of )?all (other )?(sessions|devices)/i`

// markPasswordChangeJS marks a form with two or three visible password
// inputs and nothing that makes it a sign-up or sign-in: the current
// password's input (autocomplete current-password, or named or labelled
// current, old, existing; else the first of three), the new ones, and the
// button that saves it.
const markPasswordChangeJS = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-pwc]').forEach(e => e.removeAttribute('data-yawast-pwc'));
  document.querySelectorAll('[data-yawast=pwcsave]').forEach(e => e.removeAttribute('data-yawast'));
  const hint = e => ((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('autocomplete') || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
    (e.getAttribute('aria-label') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
  // Not a decoy (Gitea's autofill dummy: tabindex -1, in an aria-hidden
  // box) nor one drawn out of sight.
  const decoy = e => e.tabIndex < 0 || e.closest('[aria-hidden=true]') || /dummy|autofill|honeypot/i.test((e.name || '') + ' ' + (e.className || '')) ||
    e.getBoundingClientRect().width < 4 || e.getBoundingClientRect().height < 4;
  const pws = Array.from(document.querySelectorAll('input[type=password]')).filter(e => vis(e) && !e.readOnly && !e.disabled && !decoy(e));
  const groups = new Map();
  for (const p of pws) {
    const scope = p.form || p.closest('section, fieldset, [role=dialog]') || document.body;
    if (!groups.has(scope)) groups.set(scope, []);
    groups.get(scope).push(p);
  }
  for (const [scope, ps] of groups) {
    if (ps.length < 2 || ps.length > 3) continue;
    const text = (scope.innerText || '').toLowerCase();
    if (/sign ?up|register|create (an |your )?account/.test(text) && !/change|update|new password/.test(text)) continue;
    // Never a form that deletes or closes anything.
    if (/delet|remov|deactivat|close (your |my |the )?account|cancel (your |my )?account/.test(text)) continue;
    let cur = ps.find(e => /current|old|existing/.test(hint(e)) && !/new/.test(hint(e)));
    if (!cur && ps.length === 3) cur = ps[0];
    const news = ps.filter(e => e !== cur);
    // The form sets a new password: an input marked or labelled so.
    if (!news.some(e => /new-password|\bnew\b/.test(hint(e)))) continue;
    if (cur) cur.setAttribute('data-yawast-pwc', 'current');
    news.forEach(e => e.setAttribute('data-yawast-pwc', 'new'));
    const label = b => ((b.textContent || '') + ' ' + (b.value || '')).replace(/\s+/g, ' ').trim();
    const b = Array.from(scope.querySelectorAll('button, input[type=submit]')).filter(vis).find(b =>
      /save|update|change|submit|set|apply|confirm/i.test(label(b)) && !/cancel|delet|remov|deactivat|close|sign ?out|log ?out/i.test(label(b)));
    if (b) b.setAttribute('data-yawast', 'pwcsave');
    const others = ` + otherSessionsWords + `.test(scope.innerText || '');
    return JSON.stringify({found: true, current: !!cur, endsOthers: others});
  }
  return JSON.stringify({found: false});
})()`

// FindPasswordChange reads the page for a form that changes the account's
// password.
func (t *Tab) FindPasswordChange() PasswordChange {
	raw, err := Evaluate[string](t, markPasswordChangeJS)
	var p PasswordChange
	if err != nil || json.Unmarshal([]byte(raw), &p) != nil {
		return PasswordChange{}
	}
	return p
}

// ChangePassword fills the form FindPasswordChange found: the current
// password, if it asks, and next in each new password input, and saves
// it. It reports whether it submitted.
func (t *Tab) ChangePassword(ctx context.Context, current, next string) bool {
	if !t.FindPasswordChange().Found {
		return false
	}
	n, err := Evaluate[int](t, `document.querySelectorAll('[data-yawast-pwc]').length`)
	if err != nil || n == 0 {
		return false
	}
	for i := range n {
		kind, _ := Evaluate[string](t, `document.querySelectorAll('[data-yawast-pwc]')[`+itoa(i)+`].getAttribute('data-yawast-pwc')`)
		v := next
		if kind == "current" {
			v = current
		}
		_, _ = Evaluate[bool](t, `(() => { document.querySelectorAll('[data-yawast-pwfill]').forEach(e => e.removeAttribute('data-yawast-pwfill'));
  const e = document.querySelectorAll('[data-yawast-pwc]')[`+itoa(i)+`]; e.setAttribute('data-yawast-pwfill', ''); e.focus(); e.value = ''; return true; })()`)
		tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		err := chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(`[data-yawast-pwfill]`), v))
		cancel()
		if err != nil {
			return false
		}
	}
	if t.clickMarked(ctx, "pwcsave") {
		return true
	}
	ok, _ := Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast-pwc]'); if (!e || !e.form) return false;
  e.form.requestSubmit ? e.form.requestSubmit() : e.form.submit(); return true; })()`)
	if ok {
		t.mu.Lock()
		t.last = time.Now()
		t.mu.Unlock()
		t.Settle(ctx)
	}
	return ok
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
