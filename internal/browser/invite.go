package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Invitations: the form that invites or adds a user to the site, the
// controls that lead to it, what the site shows after it's sent (a link to
// pass on, a temporary password), and the page an invitation's link opens.

// userNoun is who an invitation or a new account is for.
const userNoun = `(user|member|people|person|staff|team ?mate|colleague|collaborator|employee|guest|account)s?`

// findInviteJS marks the form that invites or adds a user, as findSignupJS
// marks a sign-up form (the same attributes, so it's submitted the same
// way): one with an empty input for an address, and a heading, button,
// title, or path that says it invites or adds a user. Not a list's
// search, a mail server's settings, or the administrator's own profile
// (whose address is filled in). A dialog comes before the page under it.
const findInviteJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-su], [data-yawast-role]').forEach(e => { e.removeAttribute('data-yawast-su'); e.removeAttribute('data-yawast-role'); });
  document.querySelectorAll('[data-yawast=susubmit], [data-yawast=rolebox]').forEach(e => e.removeAttribute('data-yawast'));
  const none = JSON.stringify({found: false});
  const noun = '` + userNoun + `';
  const says = new RegExp('\\binvit(e|es|ation|ations|ing)\\b|\\b(add|new|create|register)\\b.{0,20}\\b' + noun + '\\b|\\b' + noun + '\\b.{0,12}\\b(add|new|create)\\b', 'i');
  const address = /invit|(users?|members?|accounts?|staff|people)[/_-](new|create|add)|(new|create|add)[/_-](users?|members?|accounts?|staff|people)/i;
  const btnText = b => ((b.innerText || b.textContent || '') + ' ' + (b.value || '') + ' ' + (b.getAttribute('aria-label') || '') + ' ' + (b.title || '')).replace(/\s+/g, ' ').trim();
  const labels = e => { let t = e.labels ? Array.from(e.labels).map(l => l.innerText || l.textContent).join(' ') : '';
    for (const id of (e.getAttribute('aria-labelledby') || '').split(/\s+/)) { const d = id && document.getElementById(id); if (d) t += ' ' + d.textContent; }
    // A label tied to nothing, beside its input (Vue and React kits).
    if (!t.trim()) { let p = e.parentElement; for (let k = 0; k < 4 && p && !t.trim(); k++, p = p.parentElement) {
      if (p.querySelectorAll('input:not([type=hidden]), select, textarea').length > 1) break;
      const l = p.querySelector('label, legend, [class*=label]'); if (l) t = l.textContent; } }
    return t.replace(/\s+/g, ' ').trim(); };
  const attrs = e => [e.name, e.id, e.getAttribute('placeholder'), e.getAttribute('autocomplete'), e.getAttribute('aria-label')].filter(Boolean).join(' ');
  const hint = e => (attrs(e) + ' ' + labels(e)).toLowerCase();
  const type = e => e.tagName === 'INPUT' ? (e.type || 'text') : e.tagName.toLowerCase();
  const trap = e => { if (e.closest('[aria-hidden=true]')) return true; const r = e.getBoundingClientRect(); return r.right + scrollX < 0 || r.bottom + scrollY < 0; };
  const open = e => vis(e) && !e.disabled && !e.readOnly && !trap(e);
  const isEmail = e => open(e) && !e.value && (type(e) === 'email' || ['text', 'search', 'textarea'].includes(type(e)) && /e-?mail/.test(hint(e))) &&
    !/search|filter|smtp|sender|from address|reply.?to|subject|signature|template/.test(hint(e));
  const buttons = r => Array.from(r.querySelectorAll('button, input[type=submit], input[type=button], [role=button], a.button, a.btn')).filter(vis);
  const go = /\b(invite|send|add|create|save|submit|register|continue|next)\b/i;
  const admin = /^((is|make|as) )?(an? )?(global |site |system |super |instance |org(anization)? |workspace |server |grafana )?(super ?)?(admin(istrator)?s?|owner|super ?user|root)$/i;
  const stop = /cancel|close|back|discard|another|more|import|csv|upload|copy|remove|delet|generate|(sign|log) ?(in|out)|with (google|github|microsoft)/i;
  const goes = r => { const bs = buttons(r).filter(b => go.test(btnText(b)) && !stop.test(btnText(b)) && !b.getAttribute('aria-haspopup'));
    return bs.find(b => /\binvit|\bsend\b/i.test(btnText(b))) || bs.find(b => (b.type || '') === 'submit') || bs[bs.length - 1]; };
  // An input for something else than who to invite (OpenProject's wizard
  // asks for the project first), by the nearest words that say.
  const other = e => { for (let p = e, k = 0; p && p !== document.body && k < 8; p = p.parentElement, k++) {
      const t = p === e ? hint(e) : (p.innerText || '').toLowerCase();
      if (/e-?mail|\bnames?\b|people|person|\bmembers?\b|\busers?\b/.test(t)) return false;
      if (/\b(project|workspace|organi[sz]ation|department|language|team|group|role)\b/.test(t)) return true; }
    return false; };
  const dialogs = Array.from(document.querySelectorAll('[role=dialog], [role=alertdialog], [aria-modal=true], dialog[open], [class*=modal], [class*=dialog]'))
    .filter(d => vis(d) && !['BODY', 'HTML'].includes(d.tagName)).reverse();
  // Those with a button that sends: not a part of one, named for it.
  const roots = [...dialogs.filter(goes), document.body];
  for (const root of roots) {
    // The whole dialog the root is in: its heading and its buttons may be
    // beside the part that holds the form.
    const outer = root === document.body ? root : dialogs[dialogs.length - 1 - dialogs.slice().reverse().findIndex(d => d.contains(root))];
    const emails = Array.from(root.querySelectorAll('input, textarea')).filter(isEmail);
    // A dialog that invites, whose one input takes names and addresses
    // alike (Mattermost's "Add members").
    if (!emails.length && root !== document.body && /\binvit/i.test((outer.innerText || '').slice(0, 150)))
      emails.push(...Array.from(root.querySelectorAll('input[role=combobox], input[aria-autocomplete], textarea')).filter(e => open(e) && !e.value && !other(e)).slice(0, 1));
    for (const email of emails) {
      let scope = email.closest('form');
      // A form around the whole page (ASP.NET's) isn't the dialog's.
      if (!scope || !outer.contains(scope)) scope = root !== document.body ? root : null;
      if (!scope) { let p = email.parentElement; while (p && p !== document.body && !goes(p)) p = p.parentElement; scope = p || document.body; }
      const heads = Array.from((root === document.body ? document : root).querySelectorAll('h1, h2, h3, legend, [role=heading], [class*=title]')).filter(vis).slice(0, 12).map(h => h.textContent).join(' | ');
      // The dialog's own button, when its form has none (a footer's).
      const pick = goes(scope) || goes(root) || goes(outer) || Array.from(scope.querySelectorAll('button[type=submit], button:not([type])')).filter(vis).pop();
      const inputs = Array.from(scope.querySelectorAll('input, textarea, select')).filter(e => !e.disabled && !e.readOnly && !trap(e));
      const pws = inputs.filter(e => type(e) === 'password' && vis(e));
      const btns = buttons(scope).map(btnText).join(' ');
      // A sign-in form, or a sign-up's.
      if (pws.length === 1 && /\b(sign|log) ?in\b/i.test(btns)) continue;
      if (!says.test(heads + ' | ' + document.title.slice(0, 80) + ' | ' + (pick ? btnText(pick) : '') + ' | ' + (scope.getAttribute('aria-label') || '') +
        ' | ' + (root === document.body ? '' : (outer.innerText || '').replace(/\s+/g, ' ').slice(0, 150))) &&
        !address.test(location.pathname + location.hash + location.search + ' ' + (scope.getAttribute('action') || ''))) continue;
      if (/subscribe|newsletter/i.test(btns + ' ' + (scope.getAttribute('action') || ''))) continue;
      const fields = []; const radios = {}; const seen = {};
      const roleish = /\broles?\b|\bgroups?\b|access level|user ?type|permission/;
      let roles = [], control = '', firstEmail = true, user = false;
      const choice = (kind, es, label, on) => { if (control) return; control = kind; roles = es.map((e, i) => { e.setAttribute('data-yawast-role', String(i)); return {label: label(e).replace(/\s+/g, ' ').trim().slice(0, 80), chosen: on(e)}; }); };
      inputs.forEach((e, i) => {
        const t = type(e), h = hint(e); let role = '';
        const needed = !!e.required || e.getAttribute('aria-required') === 'true' || !!e.closest('.required') || /\*\s*$/.test(labels(e));
        if (['hidden', 'submit', 'button', 'file', 'image', 'reset', 'color', 'range'].includes(t)) return;
        if (t === 'select') {
          if (/role|group|access|permission|user.?type|\btype\b/.test(h) && !e.multiple) {
            if (!control) { control = 'select'; e.setAttribute('data-yawast', 'rolebox'); roles = Array.from(e.options).filter(o => !o.disabled).map(o => ({label: o.textContent.replace(/\s+/g, ' ').trim(), chosen: o.selected && o.value !== ''})); }
            return;
          }
          role = 'select';
        } else if (t === 'radio') {
          if (radios[e.name]) return; radios[e.name] = 1;
          const all = inputs.filter(x => type(x) === 'radio' && x.name === e.name);
          const box = e.closest('fieldset, [role=radiogroup], .form-group') || e.parentElement;
          if (roleish.test(h + ' ' + (box.textContent || '').toLowerCase()) || all.some(x => /admin|owner|member|editor|viewer/i.test(labels(x) + ' ' + x.value))) { choice('radio', all, x => labels(x) || x.value, x => x.checked); return; }
          role = needed ? 'radio' : '';
        } else if (t === 'checkbox') {
          // Boxes that give rights are never ticked: an administrator's is
          // cleared, and a group of roles is one choice.
          if (/\brole|\bgroup/i.test(e.name || '') && !seen.roles) { seen.roles = 1;
            choice('checkbox', inputs.filter(x => type(x) === 'checkbox' && /\brole|\bgroup/i.test(x.name || '')), x => labels(x) || x.value, x => x.checked); return; }
          if (/\badmin|super ?user|\bstaff\b/.test(h)) { if (e.checked) e.click(); return; }
          if (/must|require|change|expire|generate|show|visib/.test(h)) return;
          if (/(send|e-?mail).{0,60}(invit|notif|e-?mail|account|welcome|activat|credential|password|user)|invit|notif(y|ication)/.test(h)) role = 'sendmail';
          else if (e.required) role = 'terms';
          if (role && !vis(e) && !(e.labels && e.labels.length)) return;
        } else if (!open(e)) return;
        else if (e === email) { role = 'email'; firstEmail = false; }
        else if (e.getAttribute('role') === 'combobox' && !isEmail(e)) return; // a choice, read below
        else if (t === 'password') role = 'password';
        else if (isEmail(e)) { role = firstEmail ? 'email' : /confirm|repeat|again/.test(h) ? 'email2' : ''; firstEmail = false; }
        else if (/e-?mail/.test(h) && e.value) role = '';
        else if (/pass/.test(h)) role = e.value ? '' : 'password'; // shown: one the page suggests stays
        else if (/search|filter/.test(h) || t === 'search') role = '';
        else if (!user && /user.?name|\blogin\b|\bhandle\b|account.?name|account.?id|user.?id|\bnick/.test(h)) { role = e.value ? '' : 'username'; user = true; }
        else if (/first|given|fname|forename/.test(h)) role = 'first';
        else if (/last|family|surname|lname/.test(h)) role = 'last';
        else if (/\bname\b|display|full.?name/.test(h)) role = 'name';
        else if (t === 'date') role = needed ? 'date' : '';
        else if (t === 'number') role = needed ? 'number' : '';
        else if (t === 'tel' || /phone|mobile/.test(h)) role = needed ? 'tel' : '';
        else if (t === 'url' || /website/.test(h)) role = needed ? 'url' : '';
        else if (['text', 'textarea'].includes(t)) role = needed ? 'text' : 'other'; // register.fields may name it
        if (!role) { return; }
        if (e.value && !['select', 'password', 'email', 'username', 'terms', 'sendmail', 'radio'].includes(role)) return; // the page's own answer
        e.setAttribute('data-yawast-su', String(i));
        const f = {i: i, role: role, name: e.name || e.id || '', label: labels(e).replace(/[\s*:]+$/, '').slice(0, 80), required: needed};
        if (role === 'select') f.value = e.value || (needed ? '' : '-'); // the page's own choice, or none needed
        if (role === 'select') f.options = Array.from(e.options).map(o => o.value).filter(v => v !== '');
        if (role === 'email') f.chip = e.getAttribute('role') === 'combobox' || !!e.getAttribute('aria-autocomplete') ||
          !!e.closest('[class*=multi], [class*=tags], [class*=token], [class*=chip], [class*=pills]') && !e.closest('form');
        fields.push(f);
      });
      // Roles drawn by the page's own controls.
      if (!control) {
        const rs = Array.from(scope.querySelectorAll('[role=radio]')).filter(vis);
        if (rs.length > 1) choice('radio', rs, x => (x.innerText || '').trim().split('\n')[0] || labels(x) || btnText(x), x => x.getAttribute('aria-checked') === 'true');
      }
      if (!control) {
        const c = Array.from(scope.querySelectorAll('[role=combobox], [aria-haspopup=listbox], [aria-haspopup=menu], select, input[readonly]')).filter(vis).filter(x => x !== email && !x.contains(email))
          .find(x => { const v = (x.value || x.innerText || '').trim(); return roleish.test(hint(x)) || admin.test(v) || /^(member|user|viewer|editor|guest|basic|author|contributor)$/i.test(v); });
        if (c) { control = 'combobox'; c.setAttribute('data-yawast', 'rolebox'); // Not its own label, shown inside it while nothing is chosen.
          const own = Array.from(c.querySelectorAll('label, legend')).map(l => l.textContent.trim()).concat(labels(c));
          let v = c.value || c.innerText || ''; for (const l of own) if (l) v = v.replace(l, ''); v = v.replace(/\s+/g, ' ').trim(); roles = [{label: v.slice(0, 80), chosen: v !== '' && !/^(select|choose)/i.test(v)}]; }
      }
      // An administrator's role shown as the current choice, by whatever
      // control: not one that's merely offered.
      const offered = 'option, li, [role=option], [role=radio], [role=menuitem], [role=listbox], label, legend, th, h1, h2, h3, h4';
      let shown = Array.from(scope.querySelectorAll('input:not([type=radio]):not([type=checkbox]):not([type=hidden])')).filter(vis).map(e => e.value.trim()).find(v => admin.test(v)) ||
        Array.from(scope.querySelectorAll('select')).filter(vis).map(e => Array.from(e.selectedOptions).map(o => o.textContent.trim()).find(v => admin.test(v))).find(Boolean) ||
        Array.from(scope.querySelectorAll('*')).filter(e => !e.children.length && admin.test((e.textContent || '').trim()) && vis(e) && !e.closest(offered)).map(e => e.textContent.trim())[0] ||
        Array.from(scope.querySelectorAll('input[type=radio], input[type=checkbox]')).filter(e => e.checked).map(e => labels(e)).find(v => admin.test(v)) ||
        Array.from(scope.querySelectorAll('[role=radio][aria-checked=true], [role=checkbox][aria-checked=true], [role=switch][aria-checked=true]')).map(e => ((e.innerText || '').trim().split('\n')[0]) || labels(e)).find(v => admin.test(v)) || '';
      if (pick) pick.setAttribute('data-yawast', 'susubmit');
      const pw = pws[0];
      return JSON.stringify({found: true, captcha: false, fields: fields, roles: roles, role_control: control, admin: shown, passwordless: !fields.some(f => f.role === 'password'),
        rules: pw ? {min: Math.max(pw.minLength, 0), max: Math.max(pw.maxLength, 0), pattern: pw.getAttribute('pattern') || '', hint: (labels(pw) + ' ' + ((pw.closest('div, p, td, li') || pw).textContent || '')).replace(/\s+/g, ' ').slice(0, 300)} : {min: 0, max: 0, pattern: '', hint: ''},
        action: scope.getAttribute('action') || location.pathname});
    }
  }
  return none;
})()`

// FindInvite looks for a form that invites or adds a user on the page.
func (t *Tab) FindInvite() (SignupForm, error) { return t.findForm(findInviteJS) }

// SubmitInvite fills the page's invitation form with value's answers and
// submits it, as SubmitSignup does a sign-up form. A role is chosen first
// (ChooseRole), since the choice may redraw the form.
func (t *Tab) SubmitInvite(ctx context.Context, value func(SignupField) string) (*LoginAttempt, error) {
	return t.submitForm(ctx, t.FindInvite, value)
}

// CloseModals closes the dialogs over the page (a first-run wizard), so
// its own controls can be pressed.
func (t *Tab) CloseModals(ctx context.Context) { t.dismissModals(ctx, "[data-yawast-su]") }

// OpenRoles opens a custom role control and returns the roles it lists.
func (t *Tab) OpenRoles(ctx context.Context) []RoleOption {
	const list = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-role]').forEach(e => e.removeAttribute('data-yawast-role'));
  let os = Array.from(document.querySelectorAll('[role=option], [role=menuitem], [role=menuitemradio]')).filter(vis);
  // A list without roles for assistive tech (Directus's): what appeared.
  if (!os.length) { os = Array.from(document.querySelectorAll('li, [class*=item], [class*=option]')).filter(e => vis(e) && !e.hasAttribute('data-yawast-was') && (e.innerText || '').trim() && e.innerText.trim().length < 60);
    os = os.filter(e => !os.some(x => x !== e && e.contains(x) && x.innerText.trim() === e.innerText.trim())).filter(e => !os.some(x => x !== e && x.contains(e) && x.innerText.trim() !== e.innerText.trim() && !os.some(y => y !== x && y !== e && x.contains(y)))); }
  return JSON.stringify(os.map((e, i) => { e.setAttribute('data-yawast-role', String(i)); return {label: (e.innerText || '').split('\n')[0].trim().slice(0, 80), chosen: e.getAttribute('aria-selected') === 'true' || e.getAttribute('aria-checked') === 'true'}; })); })()`
	const press = `(() => { document.querySelectorAll('li, [class*=item], [class*=option]').forEach(e => { if (e.offsetWidth || e.offsetHeight) e.setAttribute('data-yawast-was', ''); });
  const e = document.querySelector('[data-yawast=rolebox]'); if (!e) return false; e.focus();
  for (const k of ['pointerdown', 'mousedown', 'pointerup', 'mouseup']) e.dispatchEvent(new MouseEvent(k, {bubbles: true, cancelable: true})); e.click(); return true; })()`
	if ok, _ := Evaluate[bool](t, press); !ok {
		return nil
	}
	var out []RoleOption
	for range 5 {
		time.Sleep(300 * time.Millisecond)
		raw, err := Evaluate[string](t, list)
		if err == nil && json.Unmarshal([]byte(raw), &out) == nil && len(out) > 0 || ctx.Err() != nil {
			break
		}
	}
	return out
}

// ChooseRole chooses the i-th role FindInvite (or OpenRoles) listed; of a
// group of boxes, it alone.
func (t *Tab) ChooseRole(control string, i int) bool {
	js := fmt.Sprintf(`((i, control) => {
  if (control === 'select') { const e = document.querySelector('[data-yawast=rolebox]'); if (!e) return false;
    const o = Array.from(e.options).filter(o => !o.disabled)[i]; if (!o) return false; e.value = o.value;
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); return e.value === o.value; }
  const e = document.querySelector('[data-yawast-role="' + i + '"]'); if (!e) return false;
  if (control === 'checkbox') document.querySelectorAll('[data-yawast-role]').forEach(x => { if (x !== e && x.checked) x.click(); });
  if (!e.checked) e.click(); return true; })(%d, %s)`, i, jsString(control))
	ok, _ := Evaluate[bool](t, js)
	time.Sleep(300 * time.Millisecond)
	return ok
}

// Control is a link or a button on a page: a link's address, or "".
type Control struct {
	Text string `json:"text"`
	Href string `json:"href"`
}

// InviteControls returns the page's controls that invite or add a user
// ("Invite people", "New user", a user list's bare "Add"), at most six,
// those that invite first; PressInviteControl presses one.
func (t *Tab) InviteControls() []Control {
	raw, err := Evaluate[string](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-inv]').forEach(e => e.removeAttribute('data-yawast-inv'));
  const noun = '`+userNoun+`';
  const text = e => { const t = (e.innerText || e.value || '').replace(/\s+/g, ' ').trim(); return t || (e.getAttribute('aria-label') || e.title || e.getAttribute('data-original-title') || '').trim(); };
  const invite = new RegExp('^[^a-z]{0,3}(invite|send (an )?invit(e|ation))\\b(?!.*\\b(accept|pending|history)\\b).{0,40}$', 'i');
  const add = new RegExp('^[^a-z]{0,3}(add|new|create|register)( an?| new| another)*( \\w+)?( new)? ' + noun + '( account)?$', 'i');
  const listed = new RegExp('(^|[/_=#.-])' + noun + '([/?&#_-]|$)|people|invit', 'i').test(location.pathname + location.search + location.hash);
  const bare = /^[^a-z]{0,3}(add|new|create)( new)?$/i;
  const href = /invit|(users?|members?|accounts?|staff|people)[/_-](new|create|add)\b|(new|create|add)[/_-](user|member|account|staff)/i;
  const not = /import|bulk|csv|export|group|role|token|key|delet|remov|accept|pending|revoke|resend|(sign|log) ?(in|out)/i;
  const out = [];
  for (const e of Array.from(document.querySelectorAll('a, button, [role=button], [role=menuitem], input[type=button], input[type=submit]')).filter(vis)) {
    // An icon alone, with no name a person would hear (Directus's).
    const icon = /person_?add|group_?add|user-?plus|account-?(multiple-)?plus|add-?user/i.test(e.innerHTML);
    const s = text(e) && !/^[a-z]+(_[a-z]+)+$/.test(text(e)) ? text(e) : icon ? 'Add user' : text(e), h = e.tagName === 'A' && e.getAttribute('href') && !/^(#|javascript:)/i.test(e.getAttribute('href').trim()) ? e.href : '';
    if (h && e.origin !== location.origin || h && h.split('#')[0] === location.href.split('#')[0] && !/#/.test(h) || not.test(s)) continue;
    const p = h ? new URL(h).pathname + new URL(h).search + new URL(h).hash : '';
    if (h && /delet|remov|revoke|accept|import/i.test(p)) continue;
    const rank = invite.test(s) ? 0 : add.test(s) ? 1 : p && href.test(p) ? 2 : listed && bare.test(s) ? 3 : -1;
    if (rank < 0 || h && out.some(o => o.href === h)) continue;
    out.push({e, rank, text: s.slice(0, 60), href: h});
  }
  out.sort((a, b) => a.rank - b.rank);
  return JSON.stringify(out.slice(0, 6).map((o, i) => { o.e.setAttribute('data-yawast-inv', String(i)); return {text: o.text, href: o.href}; })); })()`)
	var out []Control
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// PressInviteControl presses the i-th control InviteControls listed, and
// waits for what it opens.
func (t *Tab) PressInviteControl(ctx context.Context, i int) bool {
	ok, _ := Evaluate[bool](t, fmt.Sprintf(`(() => { const e = document.querySelector('[data-yawast-inv="%d"]'); if (!e) return false;
  document.querySelectorAll('[data-yawast=invgo]').forEach(x => x.removeAttribute('data-yawast')); e.setAttribute('data-yawast', 'invgo'); return true; })()`, i))
	if !ok || !t.clickMarked(ctx, "invgo") {
		return false
	}
	time.Sleep(500 * time.Millisecond) // a dialog drawn by the page's script
	return true
}

// UserAdminLinks returns the page's links to where users are managed, the
// nearest first: a user or member list, then the administration, then
// the settings.
func (t *Tab) UserAdminLinks() []string {
	raw, err := Evaluate[string](t, `(() => { const out = [];
  const ranks = [/^(manage |all |site |workspace |team )?(users?|members?|people|staff|accounts?|team)( (and|&) \w+| management| accounts| list)?$/i,
    /^(site |system |server )?(admin(istration)?|admin(istration)? (panel|area|console|settings|dashboard)|control panel|manage(ment)?|organi[sz]ation|workspace|team)( settings)?$/i, /^(site |all |workspace |general )?(settings|preferences|configuration)$/i];
  for (const a of document.querySelectorAll('a[href]')) {
    if (a.origin !== location.origin || /delet|log ?out|sign ?out|\/api\//i.test(a.href) || /^(#|javascript:)$/i.test(a.getAttribute('href'))) continue;
    // Its label may be hidden, or only a tooltip (an icon's).
    const ts = [a.textContent, a.getAttribute('aria-label'), a.title].filter(Boolean).map(s => s.replace(/\s+/g, ' ').trim());
    let r = ranks.findIndex(re => ts.some(s => re.test(s)));
    if (r < 0 && /\/(admin|users|members|staff)\/?$/i.test(a.pathname + a.hash)) r = 1;
    if (r < 0 && /\/settings\/?$/i.test(a.pathname + a.hash)) r = 2;
    if (r >= 0 && !out.some(o => o.h === a.href)) out.push({h: a.href, r}); }
  return JSON.stringify(out.sort((a, b) => a.r - b.r).slice(0, 8).map(o => o.h)); })()`)
	var out []string
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// shownJS lists what a page shows to pass on: the values of its inputs
// (its links, and a temporary password's), its links, and the addresses
// in its text.
const shownJS = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const links = [], secrets = [];
  const add = s => { for (const u of (s || '').match(/https?:\/\/[^\s<>"'\)\]]+/g) || []) { try { if (new URL(u).hostname === location.hostname && !links.includes(u)) links.push(u); } catch (e) {} } };
  for (const e of document.querySelectorAll('input, textarea')) { if (e.type === 'hidden') continue; add(e.value);
    const h = (e.name + ' ' + e.id + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '') + ' ' + (e.closest('div') ? e.closest('div').textContent : ''));
    if (e.readOnly && e.value && /password/i.test(h) && !/\s|:\/\//.test(e.value)) secrets.push(e.value); }
  document.querySelectorAll('a[href]').forEach(a => { if (vis(a)) add(a.href); });
  document.querySelectorAll('[data-clipboard-text], [data-copy], [data-link]').forEach(e => add(e.dataset.clipboardText || e.dataset.copy || e.dataset.link));
  add(document.body ? document.body.innerText : '');
  return JSON.stringify({links, secrets}); })()`

// Shown is what a page shows to pass on to somebody.
type Shown struct {
	Links   []string `json:"links"`   // addresses on this host
	Secrets []string `json:"secrets"` // passwords in read-only inputs
}

// Shown reads the page for links and passwords to pass on.
func (t *Tab) Shown() Shown {
	var s Shown
	if raw, err := Evaluate[string](t, shownJS); err == nil {
		_ = json.Unmarshal([]byte(raw), &s)
	}
	return s
}

// FindAccept looks for the form that takes up an invitation: a sign-up
// form, or one with a new password that asks for no address.
func (t *Tab) FindAccept() (SignupForm, error) { return t.findForm(findSignupJS + `('accept')`) }

// SubmitAccept fills the form FindAccept finds, and submits it.
func (t *Tab) SubmitAccept(ctx context.Context, value func(SignupField) string) (*LoginAttempt, error) {
	return t.submitForm(ctx, t.FindAccept, value)
}

// PressAccept presses the page's control that takes up an invitation
// ("Accept invitation", "Join the team", "Get started"): what it pressed,
// or "". Not a cookie banner's.
func (t *Tab) PressAccept(ctx context.Context) string {
	s, _ := Evaluate[string](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=accept]').forEach(e => e.removeAttribute('data-yawast'));
  const label = e => ((e.innerText || '') + ' ' + (e.value || '')).replace(/\s+/g, ' ').trim();
  const e = Array.from(document.querySelectorAll('button, input[type=submit], [role=button], a[href]')).filter(vis).find(e => {
    const s = label(e);
    if (e.closest('[id*=cookie i], [class*=cookie i], [id*=consent i], [class*=consent i]') || /cookie|declin|reject|google|github|microsoft/i.test(s) || e.hasAttribute('data-yawast-pressed')) return false;
    if (e.tagName === 'A' && e.origin !== location.origin) return false;
    return /^(accept|accept (the |this |your )?invit(e|ation)|join( \S+){0,4}|get started|set (up )?(your |my |a )?(password|account)|create (your |my |an )?(password|account)|sign ?up|register|activate( (your |my )?account)?|view in browser|continue|proceed|confirm)$/i.test(s); });
  if (!e) return ''; e.setAttribute('data-yawast', 'accept'); return label(e); })()`)
	if s == "" || !t.clickMarked(ctx, "accept") {
		return ""
	}
	time.Sleep(300 * time.Millisecond)
	return strings.TrimSpace(s)
}

// Holds reports whether a visible input on the page holds value.
func (t *Tab) Holds(value string) bool {
	ok, _ := Evaluate[bool](t, `((v) => Array.from(document.querySelectorAll('input, textarea')).some(e => e.value === v && !!(e.offsetWidth || e.offsetHeight)))(`+jsString(value)+`)`)
	return ok
}

// Missing returns the names of the page's inputs the browser says still
// need an answer (required, and empty), at most five.
func (t *Tab) Missing() []string {
	raw, err := Evaluate[string](t, `JSON.stringify(Array.from(document.querySelectorAll('input:invalid, select:invalid, textarea:invalid'))
  .filter(e => e.validity.valueMissing && !!(e.offsetWidth || e.offsetHeight)).map(e => e.name || e.id || e.placeholder || e.type).slice(0, 5))`)
	var out []string
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// Errors returns the text of the page's visible error messages, "" if it
// shows none.
func (t *Tab) Errors() string {
	s, _ := Evaluate[string](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const out = [];
  for (const e of document.querySelectorAll('[role=alert], [class*=error i], [id*=error i], [class*=invalid-feedback], [class*=danger], [aria-live=assertive]')) {
    if (!vis(e) || ['INPUT', 'BUTTON', 'A', 'FORM', 'BODY', 'MAIN'].includes(e.tagName)) continue;
    const s = (e.innerText || '').replace(/\s+/g, ' ').trim();
    if (s && s.length < 400 && !/success|created|\bsent\b|\binvited\b|\badded\b/i.test(s) && /error|invalid|required|must|can.?t|cannot|not |fail|already|taken|wrong|please|too |least|match/i.test(s) && !out.some(o => o.includes(s))) out.push(s); }
  return out.join(' | ').slice(0, 500); })()`)
	return s
}

// markCopyLinkJS marks the control that copies the site's invitation link
// ("Copy invite link", or "Copy link" in a dialog or section that
// invites).
const markCopyLinkJS = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=copylink]').forEach(e => e.removeAttribute('data-yawast'));
  const label = e => ((e.innerText || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const e = Array.from(document.querySelectorAll('button, [role=button], a')).filter(vis).find(e => { const s = label(e);
    if ((e.innerText || '').trim().length > 60 || s.length > 400 || /reset|regenerat|revoke|disable|delet/i.test(s)) return false;
    if (/copy.{0,20}\binvit|\binvit\w* link\b.{0,10}copy/i.test(s)) return true;
    if (!/^copy( (the |this )?(link|url))?$/i.test(s)) return false;
    const box = e.closest('[role=dialog], [aria-modal=true], section, form'); return !!box && /\binvit/i.test((box.innerText || '').slice(0, 300)); });
  if (!e) return false; e.setAttribute('data-yawast', 'copylink'); return true; })()`

// OffersInviteLink reports whether the page has a control that copies an
// invitation link, for anybody given it.
func (t *Tab) OffersInviteLink() bool {
	ok, _ := Evaluate[bool](t, markCopyLinkJS)
	return ok
}

// CopyInviteLink presses that control and returns the link it copies
// (read as the page hands it to the clipboard, which is left alone), or "".
func (t *Tab) CopyInviteLink(ctx context.Context) string {
	const watch = `(() => { window.__yawastCopied = '';
  const keep = s => { if (/^\s*https?:\/\/\S+\s*$/.test(s || '')) window.__yawastCopied = s.trim(); };
  try { Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
    writeText: s => { keep(s); return Promise.resolve(); }, write: () => Promise.resolve(), readText: () => Promise.resolve('')}}); } catch (e) {}
  const was = document.execCommand.bind(document);
  document.execCommand = (c, ...a) => { if (/^copy$/i.test(c)) { const e = document.activeElement; keep(e && e.value !== undefined && e.value !== '' ? e.value : String(getSelection())); return true; } return was(c, ...a); };
  return true; })()`
	if !t.OffersInviteLink() {
		return ""
	}
	if ok, _ := Evaluate[bool](t, watch); !ok || !t.clickMarked(ctx, "copylink") {
		return ""
	}
	time.Sleep(300 * time.Millisecond)
	s, _ := Evaluate[string](t, `window.__yawastCopied || ''`)
	return s
}
