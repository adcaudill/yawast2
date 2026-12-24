package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// SignupField is a sign-up form's input, and what it asks for.
type SignupField struct {
	Index    int      `json:"i"`
	Role     string   `json:"role"` // email, email2, username, password, first, last, name, text, terms, select, radio, date, tel, number, url; on an invitation form, sendmail
	Name     string   `json:"name"`
	Label    string   `json:"label,omitempty"` // on an invitation form
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"` // a select's values
	Value    string   `json:"value,omitempty"`   // a select's value as the page set it
	Chip     bool     `json:"chip,omitempty"`    // an input that takes several values, each ended by Enter
}

// PasswordRules are what a sign-up form says of its password: its input's
// minlength, maxlength, and pattern, and the text that describes it (its
// labels, its described-by text, and hints in the form).
type PasswordRules struct {
	MinLength int    `json:"min"`
	MaxLength int    `json:"max"`
	Pattern   string `json:"pattern"`
	Hint      string `json:"hint"`
}

// SignupForm describes the sign-up form on the page.
type SignupForm struct {
	Found   bool          `json:"found"`
	Captcha bool          `json:"captcha"`
	Fields  []SignupField `json:"fields"`
	Rules   PasswordRules `json:"rules"`
	// Passwordless is a sign-up form with an address and no password (the
	// site emails a link); TermsOnly, a step that asks only to accept terms.
	Passwordless bool   `json:"passwordless"`
	TermsOnly    bool   `json:"terms_only"`
	Action       string `json:"action"`
	// Roles is an invitation form's choice of role, and how it's made:
	// "select", "radio", "checkbox", or "combobox" (a custom control, whose
	// one role here is the current one; see OpenRoles).
	Roles       []RoleOption `json:"roles,omitempty"`
	RoleControl string       `json:"role_control,omitempty"`
	// Admin is an administrator's role the invitation form shows as its
	// current choice, "" for none.
	Admin string `json:"admin,omitempty"`
}

// RoleOption is a role an invitation form offers.
type RoleOption struct {
	Label  string `json:"label"`
	Chosen bool   `json:"chosen"`
}

// Has reports whether the form has a field of role.
func (f SignupForm) Has(role string) bool {
	for _, x := range f.Fields {
		if x.Role == role {
			return true
		}
	}
	return false
}

// findSignupJS marks a sign-up form's inputs (data-yawast-su) and its
// submit control. A sign-up form has a password input and an email or
// username input and says it signs up (two password inputs, a password
// marked new-password, or sign-up words in the page, form, or button), and
// isn't a sign-in form. Failing that, a form with only an address that
// says it signs up (and not that it subscribes) is a passwordless one; and
// a form with a terms box, a button, and nothing to type is a terms step.
// Each input gets a role from its type, name, label, placeholder, and
// autocomplete. A CAPTCHA on the page is reported: the scan can't solve
// one.
//
// mode is "signup", or "accept" for the page an invitation's link opens:
// there a form with a new password needs no address (the site knows it),
// nor words that say it signs up.
const findSignupJS = `((mode) => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  // A honeypot: an input a person can't see or reach (hidden from
  // assistive tech, out of the tab order, a pixel wide, off the page, or
  // transparent) that a bot fills and the site then refuses. A box or a
  // radio is only one when hidden from assistive tech or the tab order,
  // since styled ones are often visually hidden.
  const trap = e => {
    if (e.closest('[aria-hidden=true]') || e.getAttribute('tabindex') === '-1') return true;
    if (e.type === 'checkbox' || e.type === 'radio') return false;
    const r = e.getBoundingClientRect();
    if (r.width <= 2 || r.height <= 2 || r.right + scrollX < 0 || r.bottom + scrollY < 0 || r.left > document.documentElement.scrollWidth) return true;
    for (let p = e, k = 0; p && k < 4; p = p.parentElement, k++) if (parseFloat(getComputedStyle(p).opacity) < 0.1) return true;
    return false;
  };
  const usable = e => (vis(e) || e.type === 'checkbox' || e.type === 'radio') && !trap(e);
  document.querySelectorAll('[data-yawast-su]').forEach(e => e.removeAttribute('data-yawast-su'));
  document.querySelectorAll('[data-yawast=susubmit]').forEach(e => e.removeAttribute('data-yawast'));
  const captcha = !!document.querySelector('.g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"]');
  const words = /sign ?up|register|registration|create (an |your |new )?account|join|get started|new account|activate|complete/i;
  const subscribe = /subscribe|newsletter|updates|notify me|waitlist|wait list/i;
  const hintOf = e => {
    const lab = e.labels && e.labels.length ? Array.from(e.labels).map(l => l.textContent).join(' ') : '';
    return ((e.getAttribute('type') || '') + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
      (e.getAttribute('autocomplete') || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + lab).toLowerCase();
  };
  const describe = e => {
    let t = e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '';
    for (const id of (e.getAttribute('aria-describedby') || '').split(/\s+/)) { const d = id && document.getElementById(id); if (d) t += ' ' + d.textContent; }
    let p = e.parentElement;
    for (let k = 0; k < 3 && p; k++, p = p.parentElement) {
      for (const s of p.querySelectorAll('small, .help, .hint, .form-text, .description, .help-block, p, li')) t += ' ' + s.textContent;
    }
    return t.replace(/\s+/g, ' ').slice(0, 600);
  };
  const forms = Array.from(document.querySelectorAll('form'));
  if (!forms.length) forms.push(document.body);
  const btnText = b => (b.textContent || '') + ' ' + (b.value || '');
  const result = (f, inputs, kind) => {
    const fields = [];
    const pws = inputs.filter(e => e.type === 'password' && vis(e));
    let emails = 0, user = null, radios = {};
    inputs.forEach((e, i) => {
      const h = hintOf(e);
      let role = '';
      if (e.type === 'hidden' || e.type === 'submit' || e.type === 'button' || e.disabled || e.readOnly) return;
      if (e.type === 'password') role = 'password';
      else if (e.type === 'email' || (/e-?mail/.test(h) && ['text', ''].includes(e.type))) role = emails++ ? 'email2' : 'email';
      else if (e.type === 'checkbox') role = (e.required || /terms|agree|accept|tos|privacy|policy|conditions|consent|age|older/.test(h)) && !subscribe.test(h) ? 'terms' : '';
      else if (e.type === 'radio') { if (radios[e.name]) return; radios[e.name] = 1; role = e.required || e.closest('[required], .required') ? 'radio' : ''; }
      else if (e.tagName === 'SELECT') role = 'select';
      else if (e.type === 'date' || /birth|dob|date/.test(h)) role = 'date';
      else if (e.type === 'tel' || /phone|mobile|tel\b/.test(h)) role = 'tel';
      else if (e.type === 'number') role = e.required ? 'number' : '';
      else if (e.type === 'url' || /website|homepage|url/.test(h)) role = e.required ? 'url' : '';
      else if (!user && /user|login|handle|nick|screen ?name|account ?name/.test(h)) { role = 'username'; user = e; }
      else if (/first|given|fname|forename/.test(h)) role = 'first';
      else if (/last|family|sur|lname/.test(h)) role = 'last';
      else if (/name/.test(h)) role = 'name';
      else if (['text', '', 'search'].includes(e.type) || e.tagName === 'TEXTAREA') role = 'text';
      if (!role) return;
      e.setAttribute('data-yawast-su', String(i));
      const field = {i: i, role: role, name: e.name || e.id || '', required: !!e.required || !!e.closest('.required')};
      if (role === 'select') { field.options = Array.from(e.options).map(o => o.value).filter(v => v !== ''); field.value = e.value || ''; }
      fields.push(field);
    });
    const btns = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis);
    const pick = btns.find(b => words.test(btnText(b))) || btns.find(b => /continue|next|submit|save|accept|agree|finish/i.test(btnText(b))) ||
      btns.find(b => (b.type || '') === 'submit') || btns[0];
    if (pick) pick.setAttribute('data-yawast', 'susubmit');
    const pw = pws[0];
    const rules = pw ? {min: pw.minLength > 0 ? pw.minLength : 0, max: pw.maxLength > 0 ? pw.maxLength : 0, pattern: pw.getAttribute('pattern') || '', hint: describe(pw)} : {min: 0, max: 0, pattern: '', hint: ''};
    return JSON.stringify({found: true, captcha: captcha, fields: fields, rules: rules, passwordless: kind === 'passwordless',
      terms_only: kind === 'terms', action: (f.getAttribute && f.getAttribute('action')) || location.pathname});
  };
  // What a form says it does: the page's title and heading, the path its
  // action posts to (not the query, whose tokens can spell anything), and
  // its buttons.
  const actionPath = f => { const a = (f.getAttribute && f.getAttribute('action')) || ''; try { return new URL(a, location.href).pathname; } catch (e) { return a.split('?')[0]; } };
  const says = (f, btns) => document.title + ' ' + (document.querySelector('h1, h2') || {textContent: ''}).textContent + ' ' +
    actionPath(f) + ' ' + location.pathname + ' ' + btns.map(btnText).join(' ');
  const resetPage = (f, btns) => /forgot|reset|recover|lost (your )?password|reset-credentials/i.test(says(f, btns));
  // A form with a password: a sign-up, or a later step of one.
  for (const f of forms) {
    const inputs = Array.from(f.querySelectorAll('input, textarea, select')).filter(usable);
    const pws = inputs.filter(e => e.type === 'password' && vis(e));
    const email = inputs.find(e => e.type === 'email' || /e-?mail/.test(hintOf(e)) && ['text', 'email', ''].includes(e.type));
    const user = inputs.find(e => ['text', ''].includes(e.type) && /user|login|handle|nick/.test(hintOf(e)));
    if (!pws.length || !(email || user || mode === 'accept')) continue;
    const btns = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis);
    const s = says(f, btns);
    if (mode === 'accept' && pws.length < 2 && /(^|\/)(log|sign)[-_]?in\/?$/i.test(location.pathname)) continue; // the sign-in page
    if (!(mode === 'accept' || pws.length >= 2 || pws.some(p => (p.getAttribute('autocomplete') || '') === 'new-password') || words.test(s))) continue;
    // One password and a button that signs in (and doesn't say it signs
    // up) is a sign-in form, whatever the page's title says.
    const bt = btns.map(btnText).join(' ');
    if (/\b(sign|log) ?in\b/i.test(bt) && pws.length < 2 && !words.test(bt) && (pws[0].getAttribute('autocomplete') || '') !== 'new-password') continue;
    return result(f, inputs, 'password');
  }
  // An address and no password, saying it signs up and not that it
  // subscribes: the site emails a link.
  for (const f of forms) {
    const inputs = Array.from(f.querySelectorAll('input, textarea, select')).filter(usable);
    if (inputs.some(e => e.type === 'password')) continue;
    const email = inputs.find(e => e.type === 'email' || /e-?mail/.test(hintOf(e)));
    const btns = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis);
    const s = says(f, btns);
    if (email && words.test(s) && !resetPage(f, btns) && !subscribe.test(btns.map(btnText).join(' ') + ' ' + actionPath(f))) {
      return result(f, inputs, 'passwordless');
    }
  }
  // A terms step: boxes to tick, a button, nothing to type.
  for (const f of forms) {
    const inputs = Array.from(f.querySelectorAll('input, textarea, select')).filter(usable);
    const boxes = inputs.filter(e => e.type === 'checkbox' && /terms|agree|accept|tos|privacy|policy|conditions|consent/.test(hintOf(e) + ' ' + f.textContent.toLowerCase()));
    const typed = inputs.filter(e => !['checkbox', 'hidden', 'submit', 'button', 'radio'].includes(e.type) && vis(e));
    if (boxes.length && !typed.length && f !== document.body) return result(f, inputs, 'terms');
  }
  return JSON.stringify({found: false, captcha: captcha});
})`

// FindSignup looks for a sign-up form (or a step of one) on the page.
func (t *Tab) FindSignup() (SignupForm, error) { return t.findForm(findSignupJS + `('signup')`) }

func (t *Tab) findForm(js string) (SignupForm, error) {
	raw, err := Evaluate[string](t, js)
	if err != nil {
		return SignupForm{}, err
	}
	var f SignupForm
	err = json.Unmarshal([]byte(raw), &f)
	return f, err
}

// PasswordFits reports whether the page's sign-up password inputs accept pw
// by their own constraints (maxlength, minlength, pattern: the browser's
// validity check), leaving them empty again.
func (t *Tab) PasswordFits(pw string) bool {
	js, _ := json.Marshal(pw)
	ok, err := Evaluate[bool](t, `((v) => { const ps = Array.from(document.querySelectorAll('input[type=password][data-yawast-su]'));
  if (!ps.length) return true; let ok = true;
  for (const p of ps) { const old = p.value; p.value = v; if (p.maxLength > 0 && v.length > p.maxLength) ok = false; if (!p.checkValidity()) ok = false; p.value = old; }
  return ok; })(`+string(js)+`)`)
	return err == nil && ok
}

// ErrNoSignup reports a page without a sign-up form.
var ErrNoSignup = errors.New("browser: no sign-up form on the page")

// SubmitSignup fills the page's sign-up form (FindSignup) with value's
// answers, field by field with real key events (a box ticked, a select's
// or a radio group's option chosen, when value says so), submits it, and
// waits for the page to settle. value is given each field and returns ""
// to leave it alone.
func (t *Tab) SubmitSignup(ctx context.Context, value func(SignupField) string) (*LoginAttempt, error) {
	return t.submitForm(ctx, t.FindSignup, value)
}

// submitForm is SubmitSignup, for the form find marks.
func (t *Tab) submitForm(ctx context.Context, find func() (SignupForm, error), value func(SignupField) string) (*LoginAttempt, error) {
	f, err := find()
	if err != nil {
		return nil, err
	}
	if !f.Found {
		return nil, ErrNoSignup
	}
	if f.Captcha {
		return nil, errors.New("browser: the sign-up form has a CAPTCHA")
	}
	first, _ := Evaluate[string](t, "location.href")
	t.Requests()
	for _, field := range f.Fields {
		v := value(field)
		if v == "" {
			continue
		}
		sel := fmt.Sprintf(`[data-yawast-su="%d"]`, field.Index)
		js, _ := json.Marshal(v)
		switch field.Role {
		case "terms", "sendmail":
			if _, err := Evaluate[bool](t, `(() => { const e = document.querySelector('`+sel+`'); if (e && !e.checked) e.click(); return true; })()`); err != nil {
				return nil, err
			}
			continue
		case "radio":
			if _, err := Evaluate[bool](t, `(() => { const e = document.querySelector('`+sel+`'); if (!e) return false;
  const all = Array.from(document.querySelectorAll('input[type=radio][name="' + e.name + '"]')); if (!all.some(r => r.checked)) all[0].click(); return true; })()`); err != nil {
				return nil, err
			}
			continue
		case "select", "date":
			if _, err := Evaluate[bool](t, `((v) => { const e = document.querySelector('`+sel+`'); if (!e) return false; e.value = v;
  e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); return true; })(`+string(js)+`)`); err != nil {
				return nil, err
			}
			if field.Role == "select" {
				continue
			}
			if ok, _ := Evaluate[bool](t, `(() => { const e = document.querySelector('`+sel+`'); return !!e && e.value !== ''; })()`); ok {
				continue // a date input took it
			}
		}
		clear := `(() => { const e = document.querySelector('` + sel + `'); if (!e) return false; e.focus(); ` + clearInput + `(e); return true; })()`
		if ok, err := Evaluate[bool](t, clear); err != nil || !ok {
			continue
		}
		tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		err := chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(sel), v))
		cancel()
		if err != nil {
			return nil, fmt.Errorf("browser: filling %s: %w", field.Name, err)
		}
		if field.Chip {
			// An input that takes several addresses holds each one once
			// Enter is pressed (Mattermost's, Metabase's), or its suggestion,
			// which may come from the server, is taken.
			for deadline := time.Now().Add(2500 * time.Millisecond); time.Now().Before(deadline) && ctx.Err() == nil; {
				if ok, _ := Evaluate[bool](t, `((v) => Array.from(document.querySelectorAll('[role=option], [id*=option]')).some(e => (e.textContent || '').includes(v)))(`+string(js)+`)`); ok {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			tctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
			_ = chromedp.Do(tctx, chromedp.KeyEvent(kb.Enter))
			cancel()
			time.Sleep(500 * time.Millisecond)
		}
	}
	t.waitEnabled(ctx, "susubmit", 3*time.Second)
	submitted := time.Now()
	t.mu.Lock()
	t.captureDocuments = true
	t.last = submitted
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureDocuments = false; t.mu.Unlock() }()
	if t.pool.cfg.Account != nil {
		if err := t.pool.cfg.Account(ctx); err != nil {
			return nil, err
		}
	}
	submit := `(() => { const b = document.querySelector('[data-yawast=susubmit]'); if (b) { b.click(); return true; }
  const f = document.querySelector('[data-yawast-su]'); if (f && f.form) { f.form.requestSubmit ? f.form.requestSubmit() : f.form.submit(); return true; } return false; })()`
	if ok, err := Evaluate[bool](t, submit); err != nil || !ok {
		return nil, errors.New("browser: the sign-up form has no way to submit it")
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.settleAnswer(ctx, submitted)
	a := &LoginAttempt{Requests: t.Requests(), Steps: 1, Filled: []string{first}}
	t.observeEnd(a)
	return a, nil
}

// Identity is who an account is, for pages that ask again (a reset page
// that wants the address with the new password, or the username first).
type Identity struct {
	Email, Username string
	// Code, when set, gives a one-time code for a code input beside the new
	// password (Gitea's reset form asks for the authenticator's passcode).
	Code func(context.Context) (string, error)
}

// markPasswordCodeJS marks an empty one-time code input in the new
// password's form (or the page, without one): one the page marks for
// codes, or named or labelled like one.
//
//nolint:gosec // a script, not a credential
const markPasswordCodeJS = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const scope = document.querySelector('[data-yawast=pwform]') || document;
  const hintOf = e => ((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
    (e.getAttribute('aria-label') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
  const e = Array.from(scope.querySelectorAll('input')).find(e => vis(e) && !e.value && !e.readOnly && !e.disabled &&
    ['text', 'number', 'tel', ''].includes((e.getAttribute('type') || '').toLowerCase()) &&
    ((e.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code' || /otp|passcode|two.?factor|2fa|mfa|authenticat|verification code|security code/.test(hintOf(e))));
  if (!e) return false;
  e.setAttribute('data-yawast-pwcode', '1');
  return true;
})()`

// fillIdentityJS fills the page's empty visible address and username
// inputs (with real values set and input events sent), returning how many.
const fillIdentityJS = `((email, user, scope) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  let n = 0;
  const pwForm = document.querySelector('[data-yawast=pwform]');
  for (const e of document.querySelectorAll('input')) {
    if (!vis(e) || e.value || e.readOnly || e.disabled || !['text', 'email', ''].includes(e.type)) continue;
    if (scope === 'form' && !(pwForm && pwForm.contains(e))) continue;
    if (scope === 'nopw' && e.form && Array.from(e.form.querySelectorAll('input[type=password]')).some(vis)) continue;
    const h = ((e.type || '') + ' ' + (e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
      (e.getAttribute('autocomplete') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
    let v = '';
    if (e.type === 'email' || /e-?mail/.test(h)) v = email;
    else if (/user|login/.test(h)) v = user || email;
    if (!v) continue;
    e.focus(); e.value = v; e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); n++;
  }
  return n; })`

// SetPassword fills every visible password input on the page (and a text
// input for a new password, as a page showing a suggested one has),
// replacing what it holds, with password, and the address or username
// the page asks for with it, and submits; false when the page has none.
// A page that asks only who the account is (the username, beside a code
// the link filled in) is filled and submitted first.
func (t *Tab) SetPassword(ctx context.Context, password string, id Identity) (bool, error) {
	for step := 0; step < 2; step++ {
		n, err := t.markPasswords()
		if err != nil {
			return false, err
		}
		if n > 0 {
			return t.fillPasswords(ctx, n, password, id)
		}
		if step > 0 || id.Email == "" && id.Username == "" {
			return false, nil
		}
		// No password: a page that asks who the account is first.
		js, _ := json.Marshal([]string{id.Email, id.Username})
		filled, err := Evaluate[int](t, fillIdentityJS+`(...`+string(js)+`, 'nopw')`)
		if err != nil || filled == 0 {
			return false, err
		}
		if ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const e = Array.from(document.querySelectorAll('input')).find(x => vis(x) && x.value && ['text', 'email', ''].includes(x.type) &&
    !(x.form && Array.from(x.form.querySelectorAll('input[type=password]')).some(vis)));
  const f = e && e.form; if (!f) return false;
  const b = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis)[0];
  if (b) b.click(); else f.requestSubmit ? f.requestSubmit() : f.submit(); return true; })()`); !ok {
			return false, nil
		}
		t.mu.Lock()
		t.last = time.Now()
		t.mu.Unlock()
		t.Settle(ctx)
	}
	return false, nil
}

func (t *Tab) markPasswords() (int, error) {
	return Evaluate[int](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-pw]').forEach(e => e.removeAttribute('data-yawast-pw'));
  document.querySelectorAll('[data-yawast=pwsubmit], [data-yawast=pwform]').forEach(e => e.removeAttribute('data-yawast'));
  const all = Array.from(document.querySelectorAll('input')).filter(e => vis(e) && !e.readOnly && !e.disabled &&
    (e.type === 'password' || (e.type === 'text' && ((e.getAttribute('autocomplete') || '') === 'new-password' || /^pass(word)?[_-]?\d?$|new[_-]?pass/i.test(e.name || e.id || '')))));
  // By form; not a sign-in form (one password, a username, a button that
  // signs in: a sign-in module beside the page's own form); the form with
  // the most password inputs.
  const groups = new Map();
  for (const e of all) { const k = e.form || document.body; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(e); }
  const signIn = (f, ps) => {
    if (ps.length !== 1 || f === document.body) return false;
    const user = Array.from(f.querySelectorAll('input')).some(e => vis(e) && ['text', 'email', ''].includes(e.type) && /user|login|e-?mail/i.test((e.name || '') + ' ' + (e.id || '')));
    const btn = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(vis).some(b => /log ?in|sign ?in/i.test((b.textContent || '') + ' ' + (b.value || '')));
    return user && btn;
  };
  let scope = null, ps = [];
  for (const [f, g] of groups) { if (!signIn(f, g) && g.length > ps.length) { scope = f; ps = g; } }
  ps.forEach((p, i) => p.setAttribute('data-yawast-pw', String(i)));
  if (!ps.length) return 0;
  if (scope !== document.body) scope.setAttribute('data-yawast', 'pwform');
  const btns = Array.from(scope.querySelectorAll('button, input[type=submit]')).filter(vis);
  const b = btns.find(x => /save|set|change|update|continue|activate|confirm|submit|reset|log ?in|sign ?in/i.test((x.textContent || '') + ' ' + (x.value || ''))) || btns[0];
  if (b) b.setAttribute('data-yawast', 'pwsubmit');
  return ps.length; })()`)
}

func (t *Tab) fillPasswords(ctx context.Context, n int, password string, id Identity) (bool, error) {
	if id.Code != nil {
		if ok, _ := Evaluate[bool](t, markPasswordCodeJS); ok {
			c, err := id.Code(ctx)
			if err != nil {
				return false, err
			}
			tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
			err = chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(`[data-yawast-pwcode]`), c))
			cancel()
			if err != nil {
				return false, err
			}
		}
	}
	if id.Email != "" || id.Username != "" {
		js, _ := json.Marshal([]string{id.Email, id.Username})
		_, _ = Evaluate[int](t, fillIdentityJS+`(...`+string(js)+`, 'form')`)
	}
	for i := range n {
		sel := fmt.Sprintf(`[data-yawast-pw="%d"]`, i)
		_, _ = Evaluate[bool](t, `(() => { const e = document.querySelector('`+sel+`'); if (!e) return false; e.focus(); `+clearInput+`(e); return true; })()`)
		tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		err := chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(sel), password))
		cancel()
		if err != nil {
			return false, err
		}
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	if ok, _ := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=pwsubmit]'); if (b) { b.click(); return true; }
  const p = document.querySelector('[data-yawast-pw]'); if (p && p.form) { p.form.requestSubmit ? p.form.requestSubmit() : p.form.submit(); return true; } return false; })()`); !ok {
		return false, errors.New("browser: no way to submit the password")
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	return true, nil
}

// PressOnly presses the page's one call to action when the page asks
// nothing else (a one-time login link's "Log in", an activation page's
// "Confirm"): a visible button or submit input with such words (or a link
// that is the page's one step: "Click here to proceed"), on a page
// without text inputs to fill. It reports whether it pressed one.
func (t *Tab) PressOnly(ctx context.Context) bool {
	ok, err := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  if (Array.from(document.querySelectorAll('input')).some(e => vis(e) && ['text', 'email', 'password', ''].includes(e.type) && !e.value)) return false;
  const b = Array.from(document.querySelectorAll('button, input[type=submit]')).filter(vis).find(x =>
    /^\s*(log ?in|sign ?in|continue|confirm|activate|verify|proceed)\b/i.test((x.textContent || '') + ' ' + (x.value || ''))) ||
    // A link that is the page's one step (Keycloak's "» Click here to proceed").
    Array.from(document.querySelectorAll('a[href]')).filter(vis).find(x => x.origin === location.origin &&
      /^[\s\u00bb>]*(click here to (proceed|continue|confirm)|proceed|continue|confirm( (your )?e-?mail)?)\b/i.test(x.textContent || ''));
  if (!b) return false; b.click(); return true; })()`)
	if err != nil || !ok {
		return false
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	return true
}

// Text returns the page's visible text, up to n characters.
func (t *Tab) Text(n int) string {
	s, _ := Evaluate[string](t, fmt.Sprintf("document.body ? document.body.innerText.slice(0, %d) : ''", n))
	return s
}

// PressSignupControl presses the page's control that opens a sign-up
// form on the same page (Flarum's "Sign Up" button, which opens a
// dialog; a link to a fragment of the page): true if it pressed one.
func (t *Tab) PressSignupControl(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=signupgo]').forEach(e => e.removeAttribute('data-yawast'));
  const re = /^\s*(sign ?up|register|create (an |your )?account|join( now)?|get started)\s*$/i;
  const e = Array.from(document.querySelectorAll('button, [role=button], a')).filter(vis).find(e => {
    if (!re.test(e.textContent || '')) return false;
    if (e.tagName !== 'A') return true;
    const h = (e.getAttribute('href') || '').trim();
    return h === '' || h.startsWith('#') || h.startsWith('javascript:');
  });
  if (!e) return false; e.setAttribute('data-yawast', 'signupgo'); return true; })()`)
	if !ok || !t.clickMarked(ctx, "signupgo") {
		return false
	}
	time.Sleep(500 * time.Millisecond) // a dialog drawn by the page's script
	return true
}
