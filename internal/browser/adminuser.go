package browser

import (
	"context"
	"encoding/json"
	"time"
)

// An administrator's actions on one user, in the site's administration:
// finding the user, and ending its sessions, disabling, or deleting it.
// Each acts only on a page that is the user's own (IsUserPage).

// SearchUsers types query into a user list's search box and submits it;
// false when the page has none.
func (t *Tab) SearchUsers(ctx context.Context, query string) bool {
	q, _ := json.Marshal(query)
	find := `((q) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const hint = e => (e.name || '') + ' ' + (e.id || '') + ' ' + (e.placeholder || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' +
    (e.labels ? Array.from(e.labels).map(l => l.innerText).join(' ') : '');
  // Not a box for something else on the page (Nextcloud's "Search
  // groups…" beside its user list).
  const other = /group|tag|file|contact|project|channel|document|team|role|permission|setting/i;
  const boxes = Array.from(document.querySelectorAll('input')).filter(vis).filter(e => !other.test(hint(e)) && (e.type === 'search' ||
    /search|filter|query|^q$|name/i.test(hint(e)) && ['text', 'search', ''].includes(e.type)));
  // One that names users first (Mattermost's "Search users", after its
  // sidebar's "Find settings").
  const e = boxes.find(e => /user|account|member|people|person/i.test(hint(e))) || boxes[0];
  if (!e) return false;
  const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value'); d.set.call(e, q);
  e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true}));
  e.setAttribute('data-yawast', 'usersearch'); return true; })(` + string(q) + `)`
	ok, _ := Evaluate[bool](t, find)
	if !ok {
		// A search behind a button (Nextcloud's "Unified search", which
		// opens "Search in current app").
		pressed, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(document.querySelectorAll('button, [role=button], a[href="#"]')).filter(vis).find(e => {
    const t = ((e.textContent || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
    return /^(unified )?search$|search (users|accounts|people|members)/i.test(t) && !/group|contact|file/i.test(t); });
  if (!b) return false; b.setAttribute('data-yawast', 'searchgo'); return true; })()`)
		if !pressed || !t.clickMarked(ctx, "searchgo") {
			return false
		}
		time.Sleep(500 * time.Millisecond)
		if ok, _ = Evaluate[bool](t, find); !ok {
			return false
		}
	}
	_, _ = Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast=usersearch]'); if (!e) return false;
  e.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true}));
  e.dispatchEvent(new KeyboardEvent('keyup', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true}));
  if (e.form) { const b = e.form.querySelector('button, input[type=submit]'); if (b) b.click(); else e.form.requestSubmit ? e.form.requestSubmit() : e.form.submit(); }
  return true; })()`)
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	time.Sleep(500 * time.Millisecond) // a list filtered by its script, as typed
	return true
}

// userRow finds, on a user list, the row (or card) that shows the user
// (its address, or its username as a whole word), and marks what opens
// its page: a link in the row to an edit or user page, the link that
// shows the name, or the row itself.
const userRow = `((email, user) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=useropen]').forEach(e => e.removeAttribute('data-yawast'));
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const who = new RegExp((email ? esc(email) : '') + (email && user ? '|' : '') + (user ? '(^|[^\\w.+-])' + esc(user) + '($|[^\\w.+-])' : ''), 'i');
  const rows = Array.from(document.querySelectorAll('tr, li, [role=row], .card, .item, .list-group-item, .user, [class*=row]')).filter(vis)
    .filter(r => who.test(r.innerText || '') && (r.innerText || '').length < 600);
  rows.sort((a, b) => (a.innerText || '').length - (b.innerText || '').length);
  for (const r of rows) {
    const links = Array.from(r.querySelectorAll('a[href]')).filter(a => a.origin === location.origin);
    const a = links.find(a => /edit|admin|manage|settings|user_management|\/users?\/[\w-]+/i.test(a.pathname + a.search) && !/delete|remove|lock|block|logout/i.test(a.href + ' ' + a.textContent)) ||
      links.find(a => who.test(a.textContent || ''));
    if (a) { a.setAttribute('data-yawast', 'useropen'); return 'link'; }
    const c = Array.from(r.querySelectorAll('td, [role=cell], [role=gridcell], span, div')).find(c => who.test(c.innerText || '') && c.children.length === 0) || r;
    c.setAttribute('data-yawast', 'useropen'); return 'row';
  }
  return ''; })`

// OpenUser opens the user's page from a user list: true when the page
// (or the address) changed to one that IsUserPage.
func (t *Tab) OpenUser(ctx context.Context, id Identity) bool {
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	how, _ := Evaluate[string](t, userRow+"("+string(email)+", "+string(user)+")")
	if how == "" {
		return false
	}
	before, _ := Evaluate[string](t, "location.href")
	if !t.clickMarked(ctx, "useropen") {
		return false
	}
	time.Sleep(500 * time.Millisecond) // a single-page app's route
	after, _ := Evaluate[string](t, "location.href")
	return after != before && t.IsUserPage(id)
}

// HasUserRow says the page (a user list) shows the user's row.
func (t *Tab) HasUserRow(id Identity) bool {
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	how, _ := Evaluate[string](t, userRow+"("+string(email)+", "+string(user)+")")
	return how != ""
}

// IsUserPage says the page is one user's, the one given: it shows the
// address (or the username), and no more than one other address (the
// administrator's own, in the header); a list shows many.
func (t *Tab) IsUserPage(id Identity) bool {
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	ok, _ := Evaluate[bool](t, `((email, user) => { const s = document.body ? document.body.innerText : '';
  const inputs = Array.from(document.querySelectorAll('input')).map(e => e.value || '').join(' ');
  const all = s + ' ' + inputs;
  const shown = (email && all.toLowerCase().includes(email.toLowerCase())) || (user && new RegExp('(^|[^\\w.+-])' + user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\w.+-])', 'i').test(all));
  if (!shown) return false;
  const addrs = new Set((all.match(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g) || []).map(a => a.toLowerCase()));
  addrs.delete((email || '').toLowerCase());
  return addrs.size <= 1; })(`+string(email)+", "+string(user)+")")
	return ok
}

// userAction marks, on a user's page, the control for an action: kind
// revoke (end the user's sessions), disable (lock, deactivate, suspend,
// block, prohibit sign-in), or delete. Never the administrator's own
// sign-out in the page's header or navigation.
const userAction = `((kind) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  const text = e => ((e.textContent || '') + ' ' + (e.tagName === 'INPUT' ? e.value || '' : '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const res = {
    revoke: /\b(revoke|terminate|end|clear|kill|invalidate|destroy|expire|reset)\b[^.]{0,20}\bsessions?\b|\b(log|sign) ?(out|off)\b[^.]{0,20}\b(everywhere|all|sessions?|devices|user|of all)\b|^(log|sign) ?(out|off)$/i,
    disable: /^(lock|unlock-no|deactivate|disable|suspend|block|ban)\b|\b(lock|deactivate|disable|suspend|block|ban)\b[^.]{0,12}\b(user|account|this user|login)\b|prohibit (sign-?in|log-?in)/i,
    delete: /^(delete|remove|destroy)\b(?![^.]*\b(sessions?|email|address|key|token|avatar|photo|picture|2fa|two.factor)\b)|\b(delete|remove)\b[^.]{0,12}\b(user|account)\b/i,
  }[kind];
  const chrome = e => { if (e.closest('nav, [role=banner], [role=navigation], .navbar, #header, .topbar')) return true; const h = e.closest('header, .header'); return !!h && /\b(log ?out|sign ?out|log ?off)\b/i.test(h.textContent || ''); };
  const all = Array.from(document.querySelectorAll('button, a, input[type=submit], input[type=button], [role=button], [role=menuitem], [role=option]'))
    .filter(vis).filter(e => !chrome(e) && text(e).length < 60);
  // Not the administrator's own sign-out (a bare "Sign out" to /logout):
  // passed over, and the search goes on.
  const ownSignOut = e => kind === 'revoke' && /^(log|sign) ?(out|off)$/i.test(text(e)) && /\b(logout|signout|sign_out|log_out|logoff)\b/i.test(e.getAttribute('href') || '');
  const e = all.find(e => res.test(text(e)) && !ownSignOut(e));
  if (!e) return '';
  e.setAttribute('data-yawast', 'acctdel');
  return text(e); })`

// OffersUserActions says the user's page has a control for an action on
// the user (ending its sessions, disabling, or deleting it), shown or in a
// menu of actions (opened; nothing in it pressed): a public profile page
// (Nextcloud's /u/<name>) has none, an administrator's view of one
// (Flarum's) has.
func (t *Tab) OffersUserActions(ctx context.Context, id Identity) bool {
	if !t.IsUserPage(id) {
		return false
	}
	has := func() bool {
		for _, k := range []string{"disable", "delete", "revoke"} {
			if s, _ := Evaluate[string](t, userAction+`("`+k+`")`); s != "" {
				return true
			}
		}
		return false
	}
	if has() {
		return true
	}
	for i := 0; i < 2; i++ {
		if ok, _ := Evaluate[bool](t, userMenus); !ok || !t.clickMarked(ctx, "usermenu") {
			break
		}
		if has() {
			return true
		}
	}
	return false
}

// userMenus opens the page's menus of actions ("Manage user", "Actions",
// a "..." button) so the controls in them can be found.
const userMenus = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const chrome = e => { if (e.closest('nav, [role=banner], [role=navigation], .navbar, #header, .topbar')) return true; const h = e.closest('header, .header'); return !!h && /\b(log ?out|sign ?out|log ?off)\b/i.test(h.textContent || ''); };
  const text = e => ((e.textContent || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const m = Array.from(document.querySelectorAll('button, [role=button], a[href="#"], summary')).filter(vis).filter(e => !chrome(e))
    .find(e => !e.hasAttribute('data-yawast-pressed') && (/^(manage( user)?|user actions|actions?|controls|more( actions| options)?|options|\u22ee|\u2026|\.\.\.)$/i.test((e.textContent || '').replace(/\s+/g, ' ').trim()) ||
      // A menu button named for what it holds (Flarum's "Controls": its
      // aria-label "Toggle user controls dropdown menu").
      (e.getAttribute('aria-haspopup') && /action|manage|more|option|control/i.test(text(e)) && !/notification|session options|account menu/i.test(text(e)))));
  if (!m) return false; m.setAttribute('data-yawast', 'usermenu'); return true; })()`

// disableBox marks a checkbox or switch that keeps the user able to sign
// in ("Is active", "Enabled") checked, or one that stops it ("Prohibit
// login", "Blocked", "Locked") unchecked, and a radio "Block this user:
// Yes"; it returns what it found.
const disableBox = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=userbox]').forEach(e => e.removeAttribute('data-yawast'));
  // Its own label only: a container's text names other boxes too (Gitea's
  // form: "Is Administrator" beside "Disable Sign-In").
  const own = e => { const l = e.labels ? Array.from(e.labels).map(l => l.innerText).join(' ') : '';
    if (l.trim()) return l;
    for (let p = e.parentElement, k = 0; p && k < 3; p = p.parentElement, k++) { const t = (p.innerText || '').trim(); if (t) return t.length <= 60 ? t : ''; }
    return ''; };
  const label = e => (own(e) + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('aria-label') || '')).replace(/\s+/g, ' ');
  const boxes = Array.from(document.querySelectorAll('input[type=checkbox], [role=switch]')).filter(e => vis(e) || (e.labels && Array.from(e.labels).some(vis)));
  const on = e => e.getAttribute('role') === 'switch' ? e.getAttribute('aria-checked') === 'true' : e.checked;
  const stop = boxes.find(e => !on(e) && /prohibit|blocked?|locked?|suspend|banned|disabled?|deactivat/i.test(label(e)) && !/admin|2fa|two.factor|email|notif|public|private/i.test(label(e)));
  if (stop) { stop.setAttribute('data-yawast', 'userbox'); return 'stop'; }
  const keep = boxes.find(e => on(e) && /\b(is )?(active|enabled|activated|can (sign|log) ?in)\b/i.test(label(e)) && !/admin|2fa|two.factor|email|notif|public|private|restricted/i.test(label(e)));
  if (keep) { keep.setAttribute('data-yawast', 'userbox'); return 'active'; }
  const group = e => { const f = e.closest('fieldset'); return ((f && f.querySelector('legend') ? f.querySelector('legend').innerText : '') + ' ' + (e.name || '')); };
  const radio = Array.from(document.querySelectorAll('input[type=radio]')).find(e => !e.checked && /^(1|yes|true|blocked?)$/i.test(e.value) && /block|lock|suspend|disable/i.test(group(e)));
  if (radio) { radio.setAttribute('data-yawast', 'userbox'); return 'radio'; }
  return ''; })()`

// saveUser marks the button that saves the user's form after a change.
const saveUser = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  const box = document.querySelector('[data-yawast=userbox]');
  const save = e => /^(save|update|apply|submit)\b|save (&|and) close|update (user|account|profile)/i.test(((e.textContent || '') + ' ' + (e.value || '')).replace(/\s+/g, ' ').trim());
  const pick = scope => Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis).find(save);
  // The box's form first, then the page (a toolbar outside the form: Joomla's).
  const b = (box && box.form && pick(box.form)) || pick(document);
  if (!b) return false; b.setAttribute('data-yawast', 'acctdel'); return true; })()`

// UserAction takes an action on the user's page (kind: revoke, disable,
// or delete): it presses the action's control (opening a menu of actions
// for it if need be) or, to disable, changes the box that lets the user
// sign in and saves; then works through confirmation steps, giving the
// administrator's password if asked. It returns the steps taken, or nil
// when the page has no such control. The page must be the user's
// (IsUserPage): it is checked again before anything is pressed.
func (t *Tab) UserAction(ctx context.Context, kind, adminPassword string, id Identity) []string {
	if !t.IsUserPage(id) {
		return nil
	}
	k, _ := json.Marshal(kind)
	find := func() string { s, _ := Evaluate[string](t, userAction+"("+string(k)+")"); return s }
	what := find()
	for i := 0; what == "" && i < 2; i++ {
		if ok, _ := Evaluate[bool](t, userMenus); !ok || !t.clickMarked(ctx, "usermenu") {
			break
		}
		what = find()
	}
	pw, _ := json.Marshal(adminPassword)
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	args := "(" + string(pw) + ", " + string(email) + ", " + string(user)
	start, _ := Evaluate[string](t, "location.href")
	if what != "" {
		if !t.clickMarked(ctx, "acctdel") {
			return nil
		}
		return append([]string{"pressed " + what}, t.confirmSteps(ctx, args, start)...)
	}
	if kind != "disable" {
		return nil
	}
	box, _ := Evaluate[string](t, disableBox)
	if box == "" {
		return nil
	}
	if !t.clickMarked(ctx, "userbox") {
		return nil
	}
	steps := []string{"changed the " + box + " box"}
	if ok, _ := Evaluate[bool](t, saveUser); ok && t.clickMarked(ctx, "acctdel") {
		steps = append(steps, "saved")
	}
	return append(steps, t.confirmSteps(ctx, args, start)...)
}

// userEdit marks the user's page's link to its edit page ("Edit",
// "Edit user", an address ending /edit), same-origin.
const userEdit = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const chrome = e => { if (e.closest('nav, [role=banner], [role=navigation], .navbar, #header, .topbar')) return true; const h = e.closest('header, .header'); return !!h && /\b(log ?out|sign ?out|log ?off)\b/i.test(h.textContent || ''); };
  const a = Array.from(document.querySelectorAll('a[href]')).filter(vis).filter(a => a.origin === location.origin && a.href !== location.href && !chrome(a))
    .find(a => /^(edit|edit (user|account|profile)|manage)$/i.test((a.textContent || '').replace(/\s+/g, ' ').trim()) || /\/edit\/?$/.test(a.pathname));
  if (!a) return false; a.setAttribute('data-yawast', 'useredit'); return true; })()`

// OpenUserEdit follows the user's page's link to its edit page, where a
// site keeps the controls the page itself doesn't have (Gitea's "Edit"):
// true when that page too is the user's.
func (t *Tab) OpenUserEdit(ctx context.Context, id Identity) bool {
	if ok, _ := Evaluate[bool](t, userEdit); !ok || !t.clickMarked(ctx, "useredit") {
		return false
	}
	time.Sleep(300 * time.Millisecond)
	return t.IsUserPage(id)
}

// rowAction finds, on a user list, the user's row (as userRow does) and
// marks the link or button in it for an action, shown or not (a row's
// links shown only on hover: WordPress's "Delete"); it returns the
// link's address, "button" for a button, or "".
const rowAction = `((email, user, kind) => {
  document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const who = new RegExp((email ? esc(email) : '') + (email && user ? '|' : '') + (user ? '(^|[^\\w.+-])' + esc(user) + '($|[^\\w.+-])' : ''), 'i');
  const re = {disable: /^(lock|deactivate|disable|suspend|block|ban)\b/i, delete: /^(delete|remove)( user| account| permanently)?$/i, revoke: /\b(revoke|end|terminate|destroy)\b.{0,12}\bsessions?\b|\b(log|sign) ?out everywhere\b/i}[kind];
  // innerText: a row's cells apart (textContent runs them together, and a
  // username then has no edge to match on).
  const rows = Array.from(document.querySelectorAll('tr, li, [role=row]')).filter(r => who.test(r.innerText || '') && (r.innerText || '').length < 1500);
  rows.sort((a, b) => (a.innerText || '').length - (b.innerText || '').length);
  document.querySelectorAll('[data-yawast=rowmenu]').forEach(e => e.removeAttribute('data-yawast'));
  const label = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '')).replace(/\s+/g, ' ').trim();
  for (const r of rows) {
    const e = Array.from(r.querySelectorAll('a[href], button, input[type=submit]')).find(e => re.test(label(e)));
    if (e) { e.setAttribute('data-yawast', 'acctdel'); return e.tagName === 'A' ? e.href : 'button'; }
  }
  // A row's menu of actions (Mattermost's role button, a "..." button).
  for (const r of rows) {
    const m = Array.from(r.querySelectorAll('button, [role=button]')).find(e => e.getAttribute('aria-haspopup') || e.getAttribute('aria-expanded') !== null ||
      /^(actions?|more|options|manage|\u22ee|\u2026|\.\.\.|member|user|active|deactivated|admin|system admin)$/i.test(label(e)));
    if (m) { m.setAttribute('data-yawast', 'rowmenu'); return 'menu'; }
  }
  return ''; })`

// menuItem marks the open menu's item for an action.
const menuItem = `((kind) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=acctdel]').forEach(e => e.removeAttribute('data-yawast'));
  const re = {disable: /^(lock|deactivate|disable|suspend|block|ban)\b/i, delete: /^(delete|remove)( user| account| permanently)?$/i, revoke: /\b(revoke|end|terminate|destroy)\b.{0,12}\bsessions?\b|\b(log|sign) ?out everywhere\b/i}[kind];
  // What a click acts on: a button or link (Nextcloud wraps each in an
  // <li role=presentation> that a click doesn't reach), then a bare item.
  const items = Array.from(document.querySelectorAll('[role=menuitem], [role=menu] button, [role=menu] a, .dropdown-menu a, .dropdown-menu button, [role=listbox] [role=option], [role=menu] li')).filter(vis);
  // Never a wipe of the user's devices or data (Nextcloud's "Disconnect
  // all devices and delete local data").
  const wipe = /wipe|delete (local |all )?data|erase (all )?data|factory/i;
  const ok = e => re.test((e.textContent || '').replace(/\s+/g, ' ').trim()) && !wipe.test(e.textContent || '');
  // In page order, a wrapper comes before what it wraps: the clickable one
  // first.
  const e = items.find(e => ok(e) && e.tagName !== 'LI') || items.find(ok);
  if (!e) return false;
  const target = e.tagName === 'LI' ? (e.querySelector('button, a, [role=menuitem]') || e) : e;
  target.setAttribute('data-yawast', 'acctdel'); return true; })`

// HasRevokeAll says the page (a user list) has a control that ends every
// user's sessions ("Revoke All Sessions"). It is never pressed: that
// would sign out everyone.
func (t *Tab) HasRevokeAll() bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  return Array.from(document.querySelectorAll('button, a, [role=button]')).filter(vis).some(e =>
    /\b(revoke|end|terminate|clear)\b.{0,8}\ball\b.{0,12}\bsessions?\b|\b(log|sign) ?out all users\b/i.test((e.textContent || '').replace(/\s+/g, ' ').trim())); })()`)
	return ok
}

// RowAction takes an action on the user from its row in a user list
// (kind: disable or delete), for a site whose user page offers none: it
// follows the row's link for it (or presses its button), then works
// through confirmation steps. A link leads to a page that must be the
// user's (a confirmation naming it) before anything there is pressed.
func (t *Tab) RowAction(ctx context.Context, kind, adminPassword string, id Identity) []string {
	email, _ := json.Marshal(id.Email)
	user, _ := json.Marshal(id.Username)
	k, _ := json.Marshal(kind)
	// A list that draws a row's controls only once it's in view
	// (Nextcloud's): the row scrolled to first.
	_, _ = Evaluate[bool](t, `((email, user) => { const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const who = new RegExp((email ? esc(email) : '') + (email && user ? '|' : '') + (user ? '(^|[^\\w.+-])' + esc(user) + '($|[^\\w.+-])' : ''), 'i');
  const r = Array.from(document.querySelectorAll('tr, li, [role=row]')).filter(r => who.test(r.innerText || '') && (r.innerText || '').length < 1500)
    .sort((a, b) => (a.innerText || '').length - (b.innerText || '').length)[0];
  if (!r) return false; r.scrollIntoView({block: 'center'}); return true; })(`+string(email)+", "+string(user)+")")
	time.Sleep(500 * time.Millisecond)
	target, _ := Evaluate[string](t, rowAction+"("+string(email)+", "+string(user)+", "+string(k)+")")
	// A row drawn before its controls: a moment more.
	for i := 0; target == "" && i < 4 && ctx.Err() == nil; i++ {
		time.Sleep(time.Second)
		target, _ = Evaluate[string](t, rowAction+"("+string(email)+", "+string(user)+", "+string(k)+")")
	}
	if target == "" {
		return nil
	}
	start, _ := Evaluate[string](t, "location.href")
	pw, _ := json.Marshal(adminPassword)
	args := "(" + string(pw) + ", " + string(email) + ", " + string(user)
	if target == "menu" {
		if !t.clickMarked(ctx, "rowmenu") {
			return nil
		}
		if ok, _ := Evaluate[bool](t, menuItem+"("+string(k)+")"); !ok {
			return nil
		}
		target = "button"
	}
	if target == "button" {
		if !t.clickMarked(ctx, "acctdel") {
			return nil
		}
		return append([]string{"pressed the row's " + kind}, t.confirmSteps(ctx, args, start)...)
	}
	if t.Navigate(ctx, target) != nil || !t.IsUserPage(id) {
		return nil
	}
	return append([]string{"followed the row's " + kind}, t.confirmSteps(ctx, args, start)...)
}

// userPasswordField finds, on a user's page in the administration, an
// input where the administrator sets the user's password: a password (or
// new-password) input, not the administrator's own ("your password",
// "current password", to confirm an action).
//
//nolint:gosec // page script that finds a password input, not a credential
const userPasswordField = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const own = e => { const l = e.labels ? Array.from(e.labels).map(l => l.innerText).join(' ') : '';
    return (l + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' + (e.placeholder || '') + ' ' + (e.getAttribute('aria-label') || '')).replace(/\s+/g, ' '); };
  // Not a decoy for the browser's password manager (Gitea's hidden
  // _autofill_dummy_password, out of the tab order).
  const decoy = e => !!e.closest('[aria-hidden=true]') || e.tabIndex < 0 || /dummy|decoy|autofill|honeypot/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.className || ''));
  const e = Array.from(document.querySelectorAll('input')).filter(vis).find(e => !decoy(e) &&
    (e.type === 'password' || /new-password/.test(e.autocomplete || '') ||
      // A text input for it (Paperless's admin): named or labelled
      // password alone, not a hint or an expiry.
      (['text', ''].includes(e.type) && (/^(new_?)?password\d?$/i.test(e.name || '') ||
        /^\s*(new )?password:?\s*$/i.test(e.labels ? Array.from(e.labels).map(l => l.innerText).join(' ') : '')))) &&
    !/\b(your|current|old|existing|admin|own)\b|confirm (your|with)/i.test(own(e)));
  return e ? own(e).trim().slice(0, 80) || 'a password input' : ''; })()`

// setPasswordControl marks a control on a user's page that shows a way to
// give the user a password ("Set password", "Reset password", "Change
// password"), not in the page's header or navigation.
//
//nolint:gosec // page script that finds a password input, not a credential
const setPasswordControl = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const chrome = e => { if (e.closest('nav, [role=banner], [role=navigation], .navbar, #header, .topbar')) return true; const h = e.closest('header, .header'); return !!h && /\b(log ?out|sign ?out|log ?off)\b/i.test(h.textContent || ''); };
  document.querySelectorAll('[data-yawast=setpw]').forEach(e => e.removeAttribute('data-yawast'));
  const b = Array.from(document.querySelectorAll('button, a, [role=button], [role=menuitem]')).filter(vis).filter(e => !chrome(e))
    .find(e => /^(set|reset|change|update|generate)( new| user'?s?)? password$/i.test((e.textContent || '').replace(/\s+/g, ' ').trim()) ||
      // Django's admin: "you can change the password using this form",
      // a link to the user's password page.
      (e.tagName === 'A' && /\/password\/?$/.test(e.getAttribute('href') || '') && /this form|password/i.test(e.textContent || '')));
  if (!b) return false; b.setAttribute('data-yawast', 'setpw'); return true; })()`

// UserPasswordField says what input on the user's page (the page must be
// IsUserPage) lets the administrator choose the user's password, or "":
// shown, or behind a control that shows one (pressed; nothing is
// submitted).
func (t *Tab) UserPasswordField(ctx context.Context, id Identity) string {
	if !t.IsUserPage(id) {
		return ""
	}
	if s, _ := Evaluate[string](t, userPasswordField); s != "" {
		return s
	}
	if ok, _ := Evaluate[bool](t, setPasswordControl); !ok || !t.clickMarked(ctx, "setpw") {
		return ""
	}
	time.Sleep(300 * time.Millisecond)
	s, _ := Evaluate[string](t, userPasswordField)
	return s
}
