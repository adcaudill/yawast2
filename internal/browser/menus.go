package browser

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
)

// Controls a page shows only once a menu opens (an avatar's menu, "…" on
// a row, "Set New Password"): the account's settings in a dialog
// (Mattermost), a session's "Revoke" (Nextcloud), a password's fields
// (WordPress). These open them, so a search for a form can look again.

// clickable is what a person clicks.
const clickable = `button, [role=button], [role=menuitem], [role=tab], a, summary, [aria-haspopup]`

// menuJSHelpers are shared by the scripts below.
const menuJSHelpers = `const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const label = e => ((e.getAttribute('aria-label') || '') + ' ' + (e.getAttribute('title') || '') + ' ' + (e.textContent || '') + ' ' +
    Array.from(e.querySelectorAll('img[alt]')).map(i => i.alt).join(' ')).replace(/\s+/g, ' ').trim();
  const harmful = /sign ?out|log ?out|log ?off|delete|remove|revoke|deactivat|close account|leave|archive|\b(show|hide)\b/i;`

// markMenuTriggersJS marks the page's menu triggers data-yawast-menu,
// the account's first (an avatar, "Account", "Profile"), and returns how
// many.
const markMenuTriggersJS = `(() => { ` + menuJSHelpers + `
  document.querySelectorAll('[data-yawast-menu]').forEach(e => e.removeAttribute('data-yawast-menu'));
  const account = /account|profile|avatar|user|my |settings|preferences|status/i;
  const menu = /menu|more|options|actions|⋯|…|⋮|\.\.\./i;
  const out = [];
  for (const e of document.querySelectorAll(` + "`" + clickable + "`" + `)) {
    if (!vis(e) || out.includes(e)) continue;
    const l = label(e) + ' ' + (e.className && e.className.baseVal === undefined ? e.className : '');
    if (harmful.test(label(e))) continue;
    const pops = /^(true|menu|dialog|listbox)$/.test(e.getAttribute('aria-haspopup') || '') || e.getAttribute('aria-expanded') === 'false';
    if (!pops && !(menu.test(label(e)) && label(e).length < 30) && !(account.test(l) && e.querySelector('img'))) continue;
    out.push(e);
  }
  out.sort((a, b) => (account.test(label(b)) ? 1 : 0) - (account.test(label(a)) ? 1 : 0));
  out.slice(0, 8).forEach((e, i) => e.setAttribute('data-yawast-menu', String(i)));
  return Math.min(out.length, 8); })()`

// markSeenJS marks every visible control, so those a menu shows tell.
const markSeenJS = `(() => { ` + menuJSHelpers + `
  for (const e of document.querySelectorAll(` + "`" + clickable + "`" + `)) { if (vis(e)) e.setAttribute('data-yawast-seen', ''); else e.removeAttribute('data-yawast-seen'); }
  return true; })()`

// newItemsJS lists the labels of the controls a menu showed that are
// about the account: profile, settings, security, sessions.
const newItemsJS = `(() => { ` + menuJSHelpers + `
  const account = /profile|account|settings|security|password|session|device|preferences|privacy|sign-?in|login/i;
  const out = [];
  for (const e of document.querySelectorAll(` + "`" + clickable + "`" + `)) {
    if (!vis(e) || e.hasAttribute('data-yawast-seen')) continue;
    const l = label(e);
    if (l && l.length < 60 && account.test(l) && !harmful.test(l) && !out.includes(l)) out.push(l);
  }
  return JSON.stringify(out.slice(0, 4)); })()`

// expandersJS lists the labels of controls that open an account's section
// in place: a tab ("Security"), or "Edit" / "Change" / "Set New Password"
// beside a password or an email address. A control beside one is named
// with it ("Edit@password").
const expandersJS = `(() => { ` + menuJSHelpers + `
  const section = /^(security|password|sign-?in|login|sessions?|devices?|email|account|profile)( settings)?$/i;
  const open = /^(edit|change|update|set new password|change password|change email|manage)$/i;
  const out = [];
  for (const e of document.querySelectorAll(` + "`" + clickable + "`" + `)) {
    if (!vis(e) || e.hasAttribute('data-yawast-pressed')) continue;
    const l = label(e);
    if (harmful.test(l)) continue;
    if (section.test(l) && !out.includes(l)) { out.push(l); continue; }
    if (open.test(l)) {
      const around = ((e.closest('li, tr, section, fieldset, [class*=setting], [class*=section], div') || {}).innerText || '').slice(0, 200);
      const what = /password/i.test(around) || /password/i.test(l) ? 'password' : /e-?mail/i.test(around) ? 'email' : '';
      if (what && !out.includes(l + '@' + what)) out.push(l + '@' + what);
    }
  }
  return JSON.stringify(out.slice(0, 4)); })()`

// clickLabeledJS marks the first visible control labelled so (with
// "@what", the one beside a password or email) data-yawast=labeled.
const clickLabeledJS = `((want) => { ` + menuJSHelpers + `
  document.querySelectorAll('[data-yawast=labeled]').forEach(e => e.removeAttribute('data-yawast'));
  const [l, what] = want.split('@');
  for (const e of document.querySelectorAll(` + "`" + clickable + "`" + `)) {
    if (!vis(e) || label(e) !== l) continue;
    if (what) {
      const around = ((e.closest('li, tr, section, fieldset, [class*=setting], [class*=section], div') || {}).innerText || '').slice(0, 200);
      if (!(new RegExp(what === 'email' ? 'e-?mail' : what, 'i')).test(around + ' ' + l)) continue;
    }
    e.setAttribute('data-yawast', 'labeled'); return true;
  }
  return false; })`

// MenuSteps are how a form was reached past menus: the menu opened (by its
// place among the page's triggers), then controls clicked by label.
type MenuSteps []string

// MenuTriggers marks the page's menu triggers and returns how many.
func (t *Tab) MenuTriggers() int {
	n, _ := Evaluate[int](t, markMenuTriggersJS)
	return n
}

// OpenMenu opens the page's i-th menu trigger (MenuTriggers), noting the
// controls visible before, and reports whether it was clicked.
func (t *Tab) OpenMenu(ctx context.Context, i int) bool {
	_, _ = Evaluate[bool](t, markSeenJS)
	ok, _ := Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast-menu="`+strconv.Itoa(i)+`"]'); if (!e) return false;
  e.setAttribute('data-yawast', 'menu'); return true; })()`)
	return ok && t.clickMarked(ctx, "menu")
}

// MenuItems lists the account's controls the last menu opened showed.
func (t *Tab) MenuItems() []string {
	return stringsOf(t, newItemsJS)
}

// Expanders lists the controls that open an account's section in place.
func (t *Tab) Expanders() []string {
	return stringsOf(t, expandersJS)
}

// ClickLabeled clicks the visible control labelled so (Expanders' and
// MenuItems' labels), and reports whether it did.
func (t *Tab) ClickLabeled(ctx context.Context, label string) bool {
	b, _ := json.Marshal(label)
	ok, _ := Evaluate[bool](t, clickLabeledJS+"("+string(b)+")")
	return ok && t.clickMarked(ctx, "labeled")
}

// Replay takes steps again on the page the tab is on: opens the menu,
// clicks the controls. It reports whether each was there.
func (t *Tab) Replay(ctx context.Context, steps MenuSteps) bool {
	for _, s := range steps {
		if i, err := strconv.Atoi(s); err == nil {
			if t.MenuTriggers() <= i || !t.OpenMenu(ctx, i) {
				return false
			}
			continue
		}
		if !t.ClickLabeled(ctx, s) {
			return false
		}
	}
	return true
}

// SettleBriefly waits for what a click started (a dialog's requests) to
// end, at most a few seconds.
func (t *Tab) SettleBriefly(ctx context.Context) {
	t.WaitIdle(ctx, 300*time.Millisecond, 3*time.Second)
}

func stringsOf(t *Tab, js string) []string {
	s, err := Evaluate[string](t, js)
	var out []string
	if err != nil || json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}
