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
  // A new password shown in the clear (WordPress's generated one, its
  // "Hide" toggle on) is a password input all the same.
  const pws = Array.from(document.querySelectorAll('input[type=password], input[type=text][autocomplete~=new-password]'))
    .filter(e => vis(e) && !e.readOnly && !e.disabled && !decoy(e));
  const groups = new Map();
  for (const p of pws) {
    const scope = p.form || p.closest('section, fieldset, [role=dialog]') || document.body;
    if (!groups.has(scope)) groups.set(scope, []);
    groups.get(scope).push(p);
  }
  // Inputs in no form or section (Nextcloud's Vue password section): the
  // nearest element holding them all, not the whole page (whose other
  // sections, a device list to revoke, aren't this form's).
  const common = ps => { let a = ps[0].parentElement; while (a && !ps.every(p => a.contains(p))) a = a.parentElement; return a || document.body; };
  for (let [scope, ps] of groups) {
    // One input alone, when marked a new password (WordPress's profile,
    // its field shown by "Set New Password"): a sign-in's is the current.
    if ((ps.length < 2 && !(ps.length === 1 && /new-password/.test(ps[0].getAttribute('autocomplete') || ''))) || ps.length > 3) continue;
    if (scope === document.body) scope = common(ps);
    const text = (scope.innerText || '').toLowerCase();
    if (/sign ?up|register|create (an |your )?account/.test(text) && !/change|update|new password/.test(text)) continue;
    // Never a form that deletes or closes anything: unless it marks an
    // input as a new password (Joomla's profile, whose other sections say
    // "Remove"), which no delete form does.
    if (/delet|remov|deactivat|close (your |my |the )?account|cancel (your |my )?account/.test(text) &&
        !ps.some(e => /new-password/.test(e.getAttribute('autocomplete') || ''))) continue;
    let cur = ps.find(e => /current|old|existing/.test(hint(e)) && !/new/.test(hint(e)));
    if (!cur && ps.length === 3) cur = ps[0];
    const news = ps.filter(e => e !== cur);
    // The form sets a new password: an input marked or labelled so.
    if (!news.some(e => /new-password|\bnew\b/.test(hint(e)))) continue;
    if (cur) cur.setAttribute('data-yawast-pwc', 'current');
    news.forEach(e => e.setAttribute('data-yawast-pwc', 'new'));
    const label = b => ((b.textContent || '') + ' ' + (b.value || '')).replace(/\s+/g, ' ').trim();
    // Not the control that showed the form (WordPress's "Set New
    // Password", a disclosure, already pressed); a submit button first.
    const saves = Array.from(scope.querySelectorAll('button, input[type=submit]')).filter(vis).filter(b =>
      /save|update|change|submit|set|apply|confirm/i.test(label(b)) && !/cancel|delet|remov|deactivat|close|sign ?out|log ?out/i.test(label(b)) &&
      !b.hasAttribute('data-yawast-pressed') && b.getAttribute('aria-expanded') === null);
    const b = saves.find(b => (b.type || '').toLowerCase() === 'submit') || saves[0];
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
	// A modal over the page (a first-run wizard) takes the keys typed.
	t.dismissModals(ctx, "[data-yawast-pwc]")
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
  const e = document.querySelectorAll('[data-yawast-pwc]')[`+itoa(i)+`]; e.setAttribute('data-yawast-pwfill', ''); e.focus(); `+clearInput+`(e); return true; })()`)
		tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		err := chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(`[data-yawast-pwfill]`), v))
		cancel()
		if err != nil {
			return false
		}
	}
	// A save button the page enables once it has checked what was typed
	// (Nextcloud's, disabled until its password policy says yes).
	_, _ = Evaluate[bool](t, `(() => { document.querySelectorAll('[data-yawast-pwc]').forEach(e => { e.dispatchEvent(new Event('change', {bubbles: true})); e.blur(); }); return true; })()`)
	t.waitEnabled(ctx, "pwcsave", 5*time.Second)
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

// waitEnabled waits, up to max, for the element marked data-yawast=mark to
// be enabled.
func (t *Tab) waitEnabled(ctx context.Context, mark string, max time.Duration) {
	for deadline := time.Now().Add(max); time.Now().Before(deadline) && ctx.Err() == nil; {
		off, err := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=`+mark+`]'); return !!b && (b.disabled || b.getAttribute('aria-disabled') === 'true'); })()`)
		if err != nil || !off {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
