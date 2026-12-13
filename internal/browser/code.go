package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/chromedp"
)

// findCodeJS marks a page's one-time code input (an authenticator's code,
// asked for after the password), or its row of one-digit boxes, and the
// submit control near it. A page with an empty visible password input isn't
// asking for a code (a sign-in form, or one asking for a new password); one
// whose password is filled in may be, in the same form (Directus shows the
// code input beside the email and password it keeps).
//
// A single input is one the page marks for codes (autocomplete
// one-time-code), or one named or labelled like it (otp, totp, 2fa, mfa,
// passcode, verification or security code, authenticator) that takes a
// short value. Boxes are 4 to 8 visible inputs that each take one
// character, in one container. A code input in a form of more than three
// other fields, or on a page setting up an authenticator, is a settings
// page's, not a prompt.
const findCodeJS = `(() => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast-code]').forEach(e => e.removeAttribute('data-yawast-code'));
  document.querySelectorAll('[data-yawast=codesubmit]').forEach(e => e.removeAttribute('data-yawast'));
  if (Array.from(document.querySelectorAll('input[type=password]')).some(e => vis(e) && !e.value)) return JSON.stringify({found: false});
  const inputs = Array.from(document.querySelectorAll('input')).filter(e => vis(e) &&
    ['text', 'number', 'tel', ''].includes((e.getAttribute('type') || '').toLowerCase()));
  const hintOf = e => {
    const lab = e.labels && e.labels.length ? Array.from(e.labels).map(l => l.textContent).join(' ') : '';
    return ((e.name || '') + ' ' + (e.id || '') + ' ' + (e.getAttribute('placeholder') || '') + ' ' +
      (e.getAttribute('aria-label') || '') + ' ' + lab).toLowerCase();
  };
  const codeWords = /otp|totp|one.?time|2fa|two.?factor|mfa|passcode|verification|security.?code|authenticat|\bcode\b/;
  const short = e => { const m = parseInt(e.getAttribute('maxlength') || '0', 10); return m === 0 || (m >= 6 && m <= 10); };
  let boxes = [];
  const single = inputs.find(e => (e.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code') ||
    inputs.find(e => codeWords.test(hintOf(e)) && !/search|query|coupon|promo|zip|postal/.test(hintOf(e)) && short(e));
  if (single) boxes = [single];
  else {
    const ones = inputs.filter(e => e.getAttribute('maxlength') === '1');
    if (ones.length >= 4 && ones.length <= 8) {
      const holder = ones[0].form || ones[0].parentElement.parentElement;
      if (ones.every(e => holder && holder.contains(e))) boxes = ones;
    }
  }
  if (!boxes.length) return JSON.stringify({found: false});
  // Not a prompt but a settings page with a code field in it: a form of
  // many fields (WordPress's profile, where the Two Factor plugin sets up
  // an authenticator), or a page setting one up (a QR code, an otpauth://
  // URI).
  const holder = boxes[0].form || document.body;
  const fields = Array.from(holder.querySelectorAll('input, textarea, select')).filter(e => vis(e) &&
    !['hidden', 'submit', 'button', 'checkbox', 'radio', 'image', 'reset'].includes((e.getAttribute('type') || '').toLowerCase()) && !boxes.includes(e));
  if (fields.length > 3) return JSON.stringify({found: false});
  if (/otpauth(:|%3A)/i.test(document.documentElement.innerHTML) || /scan (this|the) (qr|code)|setup key|secret key/i.test(document.body.innerText)) return JSON.stringify({found: false});
  boxes.forEach((e, i) => e.setAttribute('data-yawast-code', String(i)));
  let scope = boxes[0].form || boxes[0].parentElement;
  while (scope && !scope.querySelector('button, input[type=submit], [role=button]')) scope = scope.parentElement;
  const buttons = scope ? Array.from(scope.querySelectorAll('button, input[type=submit], [role=button]')).filter(vis) : [];
  const pick = buttons.find(b => /verify|confirm|continue|submit|sign ?in|log ?in|next/i.test((b.textContent || '') + ' ' + (b.value || ''))) || buttons[0];
  if (pick) pick.setAttribute('data-yawast', 'codesubmit');
  return JSON.stringify({found: true, boxes: boxes.length, submit: !!pick});
})()`

type codeFields struct {
	Found  bool `json:"found"`
	Boxes  int  `json:"boxes"`
	Submit bool `json:"submit"`
}

func (t *Tab) findCode() codeFields {
	raw, err := Evaluate[string](t, findCodeJS)
	var f codeFields
	if err != nil || json.Unmarshal([]byte(raw), &f) != nil {
		return codeFields{}
	}
	return f
}

// AsksForCode reports whether the page asks for a one-time code.
func (t *Tab) AsksForCode() bool { return t.findCode().Found }

// ErrNoCodeInput reports a page that doesn't ask for a one-time code.
var ErrNoCodeInput = errors.New("browser: no one-time code input on the page")

// SubmitCode types the code into the page's one-time code input (one digit
// a box, for a row of boxes), submits it, waits for the page to settle, and
// records the step in a: its requests, the page filled in, and the page
// afterwards (CodeSent, and CodeAsked if a code is still asked for). code
// is called just before typing, so the code is fresh.
func (t *Tab) SubmitCode(ctx context.Context, a *LoginAttempt, code func(context.Context) (string, error)) error {
	f := t.findCode()
	if !f.Found {
		return ErrNoCodeInput
	}
	c, err := code(ctx)
	if err != nil {
		return err
	}
	// Waiting for a fresh code can take a step (30s): the page may have
	// drawn its input again meanwhile, so it's found again.
	if f = t.findCode(); !f.Found {
		return ErrNoCodeInput
	}
	if f.Boxes > 1 && len(c) != f.Boxes {
		return fmt.Errorf("browser: the page has %d code boxes for a %d-digit code", f.Boxes, len(c))
	}
	if here, err := Evaluate[string](t, "location.href"); err == nil {
		a.Filled = append(a.Filled, here)
	}
	t.Requests()
	a.CodeFrom = len(a.Requests)
	var steps []chromedp.Action[chromedp.Void]
	if f.Boxes == 1 {
		steps = append(steps, chromedp.SendKeys(chromedp.CSS(`[data-yawast-code="0"]`), c))
	} else {
		for i := range f.Boxes {
			steps = append(steps, chromedp.SendKeys(chromedp.CSS(fmt.Sprintf(`[data-yawast-code="%d"]`, i)), c[i:i+1]))
		}
	}
	if !f.Submit {
		steps = append(steps, chromedp.SendKeys(chromedp.CSS(fmt.Sprintf(`[data-yawast-code="%d"]`, f.Boxes-1)), "\r"))
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	dctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
	err = chromedp.Do(dctx, steps...)
	cancel()
	if err != nil {
		return fmt.Errorf("browser: entering the code: %w", err)
	}
	// The button, if the page is still there: some submit as soon as the
	// last digit is typed (WordPress's Two Factor plugin).
	if f.Submit {
		_, _ = Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=codesubmit]'); if (b) b.click(); return !!b; })()`)
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	a.Requests = append(a.Requests, t.Requests()...)
	a.Steps++
	a.CodeSent = true
	t.observeEnd(a)
	return nil
}
