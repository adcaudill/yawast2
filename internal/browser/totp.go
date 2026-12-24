package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// TOTPSetup is what a page shows of setting up an authenticator app.
type TOTPSetup struct {
	// URIs are otpauth:// URIs in the page (links, attributes, text).
	URIs []string `json:"uris"`
	// Keys are base32 strings the page shows near words like "key" or
	// "secret" (the key to type in by hand), spaces and dashes removed.
	Keys []string `json:"keys"`
	// QRs is how many images could be a QR code (marked data-yawast-qr).
	QRs int `json:"qrs"`
	// Code says the page has an input for a code; Name, an input for the
	// authenticator's name.
	Code bool `json:"code"`
	Name bool `json:"name"`
	// Password says the page asks only for the password (a check before
	// changing security settings).
	Password bool `json:"password"`
	// Action is the text of the control that would go on setting up an
	// authenticator app, if any (marked data-yawast=totpgo).
	Action string `json:"action"`
	// Reveal is the text of a control that shows the key to type in by
	// hand ("Unable to scan?"), marked data-yawast=totpreveal.
	Reveal string `json:"reveal"`
	// Links are same-origin links that could lead to two-factor settings.
	Links []string `json:"links"`
	// Recovery are recovery (backup, scratch) codes the page shows.
	Recovery []string `json:"recovery"`
}

// findTOTPJS reads a page for TOTP setup (see TOTPSetup).
const findTOTPJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=totpgo], [data-yawast=totpreveal], [data-yawast=totpcode], [data-yawast=totpname], [data-yawast=totpsubmit]').forEach(e => e.removeAttribute('data-yawast'));
  document.querySelectorAll('[data-yawast-qr]').forEach(e => e.removeAttribute('data-yawast-qr'));
  const out = {uris: [], keys: [], qrs: 0, code: false, name: false, password: false, action: '', reveal: '', links: [], recovery: []};
  const add = (list, v) => { if (v && !list.includes(v)) list.push(v); };
  // otpauth:// URIs anywhere: attributes, then text.
  const uriRe = /otpauth(?:%3A|:)(?:%2F|\/){2}[^\s"'<>]+/gi;
  for (const e of document.querySelectorAll('*')) {
    for (const a of e.attributes) { for (const m of (a.value.match(uriRe) || [])) add(out.uris, decodeURIComponent(m)); }
  }
  for (const m of (document.body.innerText.match(uriRe) || [])) add(out.uris, decodeURIComponent(m));
  // A key to type in: base32 (16+ characters, maybe in groups), in an
  // element whose text or label says it's a key or secret, or in a
  // read-only input or code element.
  const keyRe = /\b((?:[A-Z2-7]{4}[ -]?){3,}[A-Z2-7]{2,}=*|[A-Z2-7]{16,}=*)\b/g;
  const near = /key|secret|manual|code|enter|type|setup|set up|scan|base32/i;
  const consider = (text, ctx) => {
    for (const m of (text.match(keyRe) || [])) {
      const k = m.replace(/[ -]/g, '').replace(/=+$/, '');
      if (k.length >= 16 && k.length <= 128 && /[2-7]/.test(k + 'x') && (near.test(ctx) || /[2-7]/.test(k))) add(out.keys, k);
    }
  };
  for (const e of document.querySelectorAll('code, kbd, samp, pre, strong, b, span, p, div, td, dd, li, input, textarea')) {
    if (!vis(e)) continue;
    const own = e.tagName === 'INPUT' || e.tagName === 'TEXTAREA' ? (e.value || '') : Array.from(e.childNodes).filter(n => n.nodeType === 3).map(n => n.textContent).join(' ');
    if (!own.trim()) continue;
    const ctx = ((e.parentElement && e.parentElement.innerText) || '').slice(0, 300) + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.name || '') + ' ' + (e.id || '');
    consider(own.toUpperCase() === own ? own : own, ctx);
  }
  // Images that could be a QR code: square, at least 80px.
  let q = 0;
  for (const e of document.querySelectorAll('img, canvas, svg, object')) {
    if (!vis(e)) continue;
    const r = e.getBoundingClientRect();
    if (r.width < 80 || r.height < 80 || Math.abs(r.width - r.height) > r.width * 0.15) continue;
    if (e.tagName === 'svg' && e.closest('[data-yawast-qr]')) continue;
    e.setAttribute('data-yawast-qr', String(q++));
  }
  out.qrs = q;
  // Inputs.
  const inputs = Array.from(document.querySelectorAll('input')).filter(e => vis(e) && !e.disabled && !e.readOnly);
  const hint = e => ((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' + (e.getAttribute('autocomplete') || '') + ' ' +
    (e.getAttribute('aria-label') || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')).toLowerCase();
  const code = inputs.find(e => ['text', 'number', 'tel', ''].includes(e.type) && (e.getAttribute('autocomplete') === 'one-time-code' ||
    /otp|totp|code|token|passcode|pin|verif|auth/.test(hint(e)) || (e.maxLength >= 6 && e.maxLength <= 8 && e.inputMode === 'numeric')));
  if (code) { code.setAttribute('data-yawast', 'totpcode'); out.code = true; }
  // A name for the authenticator: only in a small form of its own (not a
  // profile's first and last name, beside a code field set into it).
  const small = code && (code.form ? Array.from(code.form.querySelectorAll('input, textarea, select')).filter(e => vis(e) && !['hidden', 'submit', 'button', 'checkbox', 'radio'].includes(e.type)).length <= 3 : true);
  const name = small ? inputs.find(e => e !== code && ['text', ''].includes(e.type) && /name|label|device|nickname/.test(hint(e)) && (!code.form || code.form.contains(e))) : null;
  if (name && code) { name.setAttribute('data-yawast', 'totpname'); out.name = true; }
  const pws = inputs.filter(e => e.type === 'password');
  out.password = pws.length === 1 && !code && inputs.filter(e => ['text', 'email', ''].includes(e.type)).length === 0;
  if (out.password) pws[0].setAttribute('data-yawast', 'totpcode');
  // The control that submits the code (or the password), in its form.
  const field = code || (out.password ? pws[0] : null);
  if (field) {
    const scope = field.form || document.body;
    const btns = Array.from(scope.querySelectorAll('button, input[type=submit], a[role=button]')).filter(vis);
    const b = btns.find(x => /verify|confirm|enable|activate|submit|save|continue|next|done|finish|check|update/i.test((x.textContent || '') + ' ' + (x.value || '')) &&
      !/cancel|disable|remove|back/i.test((x.textContent || '') + ' ' + (x.value || ''))) || btns.find(x => (x.type || '') === 'submit');
    if (b) b.setAttribute('data-yawast', 'totpsubmit');
  }
  // Controls that go on setting up an app, or show the key.
  const text = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const controls = Array.from(document.querySelectorAll('button, a, input[type=submit], input[type=button], input[type=checkbox], [role=button], summary, label')).filter(vis);
  const reveal = controls.find(e => /unable to scan|can.?t scan|cannot scan|enter (the |this )?(key|code|secret) manually|manual(ly)? entry|show (the )?(key|secret|code)|text code|setup key|enter a setup key/i.test(text(e)));
  if (reveal) { reveal.setAttribute('data-yawast', 'totpreveal'); out.reveal = text(reveal).slice(0, 80); }
  const notThis = /disable|remove|delete|turn off|deactivate|webauthn|security key|passkey|sms|text message|phone|email|u2f|yubikey|hardware|reset|regenerate|sign ?out|log ?out|cancel/i;
  let go = controls.find(e => /authenticator|totp|one.time password|otp|app\b/i.test(text(e)) && /enable|set ?up|add|activate|configure|turn on|register|use|new|create/i.test(text(e)) && !notThis.test(text(e))) ||
    controls.find(e => /(enable|set ?up|add|activate|configure|turn on).{0,30}(two.?factor|2fa|mfa|multi.?factor|2.step|two.step)/i.test(text(e)) && !notThis.test(text(e))) ||
    controls.find(e => e.type === 'checkbox' && !e.checked && /totp|authenticator|time.based/i.test(text(e) + ' ' + (e.name || '') + ' ' + (e.id || '') +
      ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '')));
  // A plain "Enroll" or "Enable": where it leads (a two-factor URL), or the
  // section it's in, says what it sets up.
  const where = e => ((e.getAttribute && e.getAttribute('href')) || '') + ' ' + (e.form ? (e.form.getAttribute('action') || '') : '') + ' ' + (e.getAttribute('formaction') || '');
  const tfa = /two.?factor|2fa|mfa|multi.?factor|authenticator|totp|one.time password|2.step|two.step|mobile app/i;
  // What a plain "Enroll" belongs to: the first enclosing part of the page
  // that says (two-factor, or something else).
  const about = /two.?factor|2fa|mfa|multi.?factor|authenticator|totp|one.time password|2.step|two.step|mobile app|security key|webauthn|passkey|sms|phone|backup code|recovery code/i;
  const section = e => { for (let p = e.parentElement, k = 0; p && k < 10; p = p.parentElement, k++) {
    const t = (p.innerText || '').slice(0, 600); if (about.test(t)) return t.match(about)[0]; } return ''; };
  const setupWord = /^\s*(enroll|enable|set ?up|activate|add|configure|turn on|start|get started|setup)\b/i;
  const keys = /security key|webauthn|passkey|u2f|yubikey|sms|phone/i;
  if (!go) go = controls.find(e => setupWord.test(text(e)) && tfa.test(where(e)) && !notThis.test(text(e)) && !keys.test(where(e))) ||
    controls.find(e => setupWord.test(text(e)) && tfa.test(section(e)) && !keys.test(section(e)) && !notThis.test(text(e)));
  // A control folded into a menu by a narrow window (Keycloak's account
  // console): hidden, but its own words say exactly what it does, and a
  // script's click works on it.
  if (!go) go = Array.from(document.querySelectorAll('button, a, [role=button]')).find(e => !vis(e) &&
    /authenticator|totp|one.time password/i.test(text(e)) && /set ?up|enable|add|configure|activate/i.test(text(e)) && !notThis.test(text(e)));
  if (go && !out.code) { go.setAttribute('data-yawast', 'totpgo'); out.action = text(go).slice(0, 80) || (go.name || go.id || 'checkbox'); }
  // Links toward two-factor settings.
  for (const a of document.querySelectorAll('a[href]')) {
    const t = text(a) + ' ' + a.getAttribute('href');
    if (a.origin === location.origin && /two.?factor|2fa|mfa|multi.?factor|authenticat|security|otp|2.step|two.step|sign.?in methods|signing in/i.test(t) && !notThis.test(text(a))) add(out.links, a.href.split('#')[0] === location.href.split('#')[0] ? a.href : a.href);
  }
  out.links = out.links.slice(0, 8);
  // Recovery codes: five or more alike codes, near words that say so.
  const rec = /recovery|backup|scratch|emergency|one.time use|single.use/i;
  if (rec.test(document.body.innerText)) {
    // Two to four groups (Redmine's "a1b2 c3d4 e5f6"), or one run of 8 to
    // 12; the longest shape first, so a code isn't cut in two.
    const codes = document.body.innerText.match(/\b(?:[A-Za-z0-9]{3,6}[- ]){1,3}[A-Za-z0-9]{3,6}\b|\b[A-Za-z0-9]{8,12}\b/g) || [];
    const digits = codes.filter(c => /\d/.test(c));
    const groups = {};
    for (const c of digits) { const shape = c.replace(/[A-Za-z]/g, 'a').replace(/\d/g, 'a'); (groups[shape] = groups[shape] || []).push(c); }
    for (const g of Object.values(groups)) if (g.length >= 5 && g.length <= 30 && g.length > out.recovery.length) out.recovery = Array.from(new Set(g));
    // A single scratch code (Gitea's): letters and digits next to the
    // words that say so.
    if (!out.recovery.length) {
      const m = document.body.innerText.match(/(scratch|recovery|backup|emergency)[^.\n]{0,80}?\b([A-Za-z0-9]{8,16})\b/i);
      if (m && /\d/.test(m[2]) && /[A-Za-z]/.test(m[2] + 'a')) out.recovery = [m[2]];
    }
  }
  return JSON.stringify(out);
})()`

// FindTOTPSetup reads the page for setting up an authenticator app.
func (t *Tab) FindTOTPSetup() (TOTPSetup, error) {
	raw, err := Evaluate[string](t, findTOTPJS)
	if err != nil {
		return TOTPSetup{}, err
	}
	var s TOTPSetup
	err = json.Unmarshal([]byte(raw), &s)
	return s, err
}

// QRImage returns a picture of the i'th image FindTOTPSetup marked as a
// possible QR code (PNG).
func (t *Tab) QRImage(ctx context.Context, i int) ([]byte, error) {
	type rect struct{ X, Y, W, H float64 }
	raw, err := Evaluate[string](t, fmt.Sprintf(`(() => { const e = document.querySelector('[data-yawast-qr="%d"]'); if (!e) return '';
  e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect();
  return JSON.stringify({X: r.left + scrollX, Y: r.top + scrollY, W: r.width, H: r.height}); })()`, i))
	if err != nil || raw == "" {
		return nil, errors.New("browser: no such image")
	}
	var r rect
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return nil, err
	}
	beyond := true
	// A margin of white around the code helps the decoder find it.
	const pad = 12
	res, err := call(t.ctx, page.CaptureScreenshot, page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatPng,
		CaptureBeyondViewport: &beyond, Clip: &page.Viewport{X: r.X - pad, Y: r.Y - pad, Width: r.W + 2*pad, Height: r.H + 2*pad, Scale: 2}})
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// clickMarked clicks the element marked data-yawast=mark and waits for the
// page to settle.
func (t *Tab) clickMarked(ctx context.Context, mark string) bool {
	ok, err := Evaluate[bool](t, `(() => { const e = document.querySelector('[data-yawast=`+mark+`]'); if (!e) return false; e.setAttribute('data-yawast-pressed', ''); e.click(); return true; })()`)
	if err != nil || !ok {
		return false
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	return true
}

// TOTPGo presses the control that goes on setting up an authenticator
// app (FindTOTPSetup's Action).
func (t *Tab) TOTPGo(ctx context.Context) bool { return t.clickMarked(ctx, "totpgo") }

// TOTPReveal presses the control that shows the key to type in by hand.
func (t *Tab) TOTPReveal(ctx context.Context) bool { return t.clickMarked(ctx, "totpreveal") }

// SubmitTOTP types value (a code, or the password when the page asks only
// for it) into the input FindTOTPSetup marked, a name for the
// authenticator if the page asks, and submits.
func (t *Tab) SubmitTOTP(ctx context.Context, value, name string) error {
	fill := func(mark, v string) error {
		sel := `[data-yawast=` + mark + `]`
		if ok, _ := Evaluate[bool](t, `(() => { const e = document.querySelector('`+sel+`'); if (!e) return false; e.focus(); `+clearInput+`(e); return true; })()`); !ok {
			return nil
		}
		tctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		defer cancel()
		return chromedp.Do(tctx, chromedp.SendKeys(chromedp.CSS(sel), v))
	}
	if name != "" {
		if err := fill("totpname", name); err != nil {
			return err
		}
	}
	if err := fill("totpcode", value); err != nil {
		return err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	ok, err := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=totpsubmit]'); if (b) { b.click(); return true; }
  const c = document.querySelector('[data-yawast=totpcode]'); if (c && c.form) { c.form.requestSubmit ? c.form.requestSubmit() : c.form.submit(); return true; }
  if (c) { c.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true})); return true; } return false; })()`)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("browser: no way to submit the code")
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	return nil
}

// DisableTOTP presses the control on the page that turns off the
// authenticator app (or two-factor authentication), accepting any "are you
// sure?" dialog and pressing one confirmation button after it. asked says
// the site then asked for the password or a code; pressed, that a control
// was found and pressed.
func (t *Tab) DisableTOTP(ctx context.Context) (asked, pressed bool) {
	const find = `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=totpoff]').forEach(e => e.removeAttribute('data-yawast'));
  window.confirm = () => true;
  const text = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.title || '')).replace(/\s+/g, ' ').trim();
  const off = /disable|remove|turn off|deactivate|delete|unenroll|reset/i;
  const tfa = /two.?factor|2fa|mfa|multi.?factor|authenticator|totp|one.time password|2.step|two.step|mobile app/i;
  const keys = /security key|webauthn|passkey|password\b(?! reset)|account|session|device activity/i;
  // What a plain "Delete" belongs to: the first enclosing part of the page
  // that says (two-factor, or something else: a passkey, a password).
  const about = /two.?factor|2fa|mfa|multi.?factor|authenticator|totp|one.time password|2.step|two.step|mobile app|security key|webauthn|passkey|password|backup code|recovery code/i;
  const section = e => { for (let p = e.parentElement, k = 0; p && k < 10; p = p.parentElement, k++) {
    const t = (p.innerText || '').slice(0, 600); if (about.test(t)) return t.match(about)[0]; } return ''; };
  const sectionIsTFA = e => tfa.test(section(e));
  const all = Array.from(document.querySelectorAll('button, a, input[type=submit], input[type=button], [role=button], input[type=checkbox]'));
  const e = all.filter(vis).find(e => off.test(text(e)) && (tfa.test(text(e)) || tfa.test((e.getAttribute('href') || '') + ' ' + (e.form ? e.form.getAttribute('action') || '' : '')))) ||
    all.filter(vis).find(e => off.test(text(e)) && sectionIsTFA(e) && !keys.test(text(e))) ||
    all.filter(vis).find(e => e.type === 'checkbox' && e.checked && /totp|authenticator/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : ''))) ||
    all.find(e => !vis(e) && off.test(text(e)) && tfa.test(text(e)));
  if (!e) return false;
  e.setAttribute('data-yawast', 'totpoff');
  return true; })()`
	asks := func() bool {
		ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  return Array.from(document.querySelectorAll('input')).some(e => vis(e) && !e.value && (e.type === 'password' ||
    e.getAttribute('autocomplete') === 'one-time-code' || /otp|totp|code|token|passcode/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '')))); })()`)
		return ok
	}
	if ok, _ := Evaluate[bool](t, find); !ok {
		return false, false
	}
	// The control's own form has the password to fill in: pressed with it
	// empty, a site may answer with an error and no form.
	if ok, _ := Evaluate[bool](t, `(() => { const f = document.querySelector('[data-yawast=totpoff]').form;
  return !!f && Array.from(f.querySelectorAll('input')).some(e => e.getClientRects().length && !e.value && (e.type === 'password' || e.getAttribute('autocomplete') === 'one-time-code')); })()`); ok {
		return true, true
	}
	if !t.clickMarked(ctx, "totpoff") {
		return false, false
	}
	if asks() {
		return true, true
	}
	// A confirmation step: one more press of a button that confirms.
	_, _ = Evaluate[bool](t, `(() => { window.confirm = () => true; const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(document.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis).find(e =>
    /^\s*(yes|confirm|disable|remove|turn off|deactivate|delete|continue|ok)\b/i.test((e.textContent || '') + ' ' + (e.value || '')));
  if (b) { b.setAttribute('data-yawast', 'totpoff'); return true; } return false; })()`)
	t.clickMarked(ctx, "totpoff")
	return asks(), true
}

// SetUpRecovery presses the control that shows (or makes) recovery codes,
// when the site sets them up apart from the app ("Backup codes: Setup",
// "Generate backup codes"), reads them, and presses a button that
// confirms them if the page asks. It returns the codes, or none.
//
// A site that asks for a current code first (Redmine) gets one from code.
func (t *Tab) SetUpRecovery(ctx context.Context, code func(context.Context) (string, error)) []string {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=recgo]').forEach(e => e.removeAttribute('data-yawast'));
  const text = e => ((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.getAttribute('href') || '')).replace(/\s+/g, ' ');
  const rec = /backup.?codes?|recovery.?codes?|scratch|emergency codes?/i;
  const go = /set ?up|generate|create|view|show|get|enable|add|new|download|print/i;
  const section = e => { for (let p = e.parentElement, k = 0; p && k < 6; p = p.parentElement, k++) { const t = (p.innerText || '').slice(0, 400); if (t.length > 20) return t; } return ''; };
  const c = Array.from(document.querySelectorAll('button, a, input[type=submit], [role=button]')).filter(vis).find(e =>
    !/regenerate|disable|remove|delete|reset/i.test(text(e)) && go.test(text(e)) && (rec.test(text(e)) || rec.test(section(e).split('\n')[0] + ' ' + section(e).slice(0, 120))));
  if (!c) return false; c.setAttribute('data-yawast', 'recgo'); return true; })()`)
	if !ok || !t.clickMarked(ctx, "recgo") {
		return nil
	}
	s, err := t.FindTOTPSetup()
	if err == nil && len(s.Recovery) == 0 && (s.Code || s.Password) && code != nil {
		c, cerr := code(ctx)
		if cerr != nil || t.SubmitTOTP(ctx, c, "") != nil {
			return nil
		}
		s, err = t.FindTOTPSetup()
	}
	if err != nil || len(s.Recovery) == 0 {
		return nil
	}
	// "Confirm and enable", "I've saved them", "Done".
	if ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(document.querySelectorAll('button, input[type=submit], a[role=button]')).filter(vis).find(e =>
    /confirm|enable|saved|stored|done|continue|finish|activate|i have/i.test((e.textContent || '') + ' ' + (e.value || '')) && !/cancel|back|regenerate/i.test((e.textContent || '') + ' ' + (e.value || '')));
  if (b) { b.setAttribute('data-yawast', 'recgo'); return true; } return false; })()`); ok {
		t.clickMarked(ctx, "recgo")
	}
	return s.Recovery
}

// UseRecovery presses a code prompt's way to enter a recovery code
// instead ("Use a recovery code", "Use your scratch code"), if it has one.
func (t *Tab) UseRecovery(ctx context.Context) bool {
	ok, _ := Evaluate[bool](t, `(() => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(document.querySelectorAll('a, button, [role=button], input[type=submit], input[type=radio], label')).filter(vis).find(e =>
    /recovery|backup|scratch|emergency/i.test((e.textContent || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('href') || '') + ' ' + (e.getAttribute('aria-label') || '')));
  if (!b) return false; b.setAttribute('data-yawast', 'recuse'); return true; })()`)
	return ok && t.clickMarked(ctx, "recuse")
}
