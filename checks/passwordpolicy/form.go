package passwordpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/inject"
)

// A field is an input of a form, as the page describes it.
type field struct {
	ID           string   `json:"id"`
	Tag          string   `json:"tag"`
	Type         string   `json:"type"`
	Name         string   `json:"name"`
	ElID         string   `json:"elid"`
	Autocomplete string   `json:"autocomplete"`
	Label        string   `json:"label"`
	Required     bool     `json:"required"`
	MaxLength    int      `json:"maxlength"`
	MinLength    int      `json:"minlength"`
	Pattern      string   `json:"pattern"`
	Options      []string `json:"options"`
	PasteBlocked bool     `json:"pasteBlocked"`
}

func (f field) describe() string {
	return strings.ToLower(f.Name + " " + f.ElID + " " + f.Autocomplete + " " + f.Label)
}

func (f field) isPassword() bool {
	return f.Type == "password" || strings.Contains(f.Autocomplete, "new-password") || strings.Contains(f.Autocomplete, "current-password")
}

var currentPW = regexp.MustCompile(`current|old|existing|present`)

func (f field) isCurrent() bool {
	return strings.Contains(f.Autocomplete, "current-password") || currentPW.MatchString(strings.ToLower(f.Name+" "+f.ElID+" "+f.Label))
}

// A form is a group of inputs with a password field: a <form>, or the
// nearest element holding a button.
type form struct {
	Index   int     `json:"index"`
	Method  string  `json:"method"`
	Action  string  `json:"action"`
	Fields  []field `json:"fields"`
	Submit  bool    `json:"submit"`
	Text    string  `json:"text"`
	Heading string  `json:"heading"`
	Captcha bool    `json:"captcha"`
}

// Form roles.
const (
	roleRegister = "registration"
	roleChange   = "password change"
)

var (
	registerText = regexp.MustCompile(`(?i)sign[\s_-]?up|register|registration|create (?:an |your |new )?account|join|enrol`)
	changeText   = regexp.MustCompile(`(?i)change (?:your )?password|new password|update (?:your )?password|reset (?:your )?password`)
)

// role says what a form is for, and its new password field and the
// field confirming it; "" for sign-in forms and the like.
func (f form) role(page string) (role string, pw, confirm *field) {
	var current, others []*field
	for i := range f.Fields {
		fl := &f.Fields[i]
		if !fl.isPassword() {
			continue
		}
		if fl.isCurrent() && !strings.Contains(fl.Autocomplete, "new-password") {
			current = append(current, fl)
		} else {
			others = append(others, fl)
		}
	}
	if len(others) == 0 {
		return "", nil, nil
	}
	pw = others[0]
	if len(others) > 1 {
		confirm = others[1]
	}
	text := f.Text + " " + f.Heading + " " + page
	switch {
	case len(current) > 0:
		return roleChange, pw, confirm
	case strings.Contains(pw.Autocomplete, "new-password") || confirm != nil || registerText.MatchString(text):
		if changeText.MatchString(text) && !registerText.MatchString(text) {
			return roleChange, pw, confirm // a reset or a change without the current password
		}
		return roleRegister, pw, confirm
	}
	return "", nil, nil
}

// formsJS marks the page's password forms' inputs and submit controls and
// describes them.
const formsJS = `(() => {
  const vis = (e) => { const st = getComputedStyle(e); return !(e.disabled || st.display === 'none' || st.visibility === 'hidden' || (e.offsetParent === null && st.position !== 'fixed')); };
  const pws = Array.from(document.querySelectorAll('input[type=password], input[autocomplete~="new-password"], input[autocomplete~="current-password"]')).filter(vis);
  const groups = [];
  for (const p of pws) {
    let root = p.form;
    if (!root) {
      root = p.parentElement;
      while (root && root !== document.body && !root.querySelector('button, input[type=submit]')) root = root.parentElement;
      root = root || document.body;
    }
    if (!groups.find((g) => g.root === root)) groups.push({root});
  }
  const out = [];
  groups.forEach((g, gi) => {
    const fields = [];
    let fi = 0;
    for (const e of g.root.querySelectorAll('input, select, textarea')) {
      const type = (e.getAttribute('type') || '').toLowerCase() || (e.tagName === 'TEXTAREA' ? 'textarea' : e.tagName === 'SELECT' ? 'select' : 'text');
      if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'image' || type === 'reset' || !vis(e)) continue;
      const id = gi + '-' + (fi++);
      e.setAttribute('data-yawast-pp', id);
      let label = e.labels ? Array.from(e.labels).map((l) => l.textContent).join(' ') : '';
      label += ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.getAttribute('placeholder') || '');
      let pasteBlocked = false;
      if (type === 'password') {
        const ev = new ClipboardEvent('paste', {cancelable: true, bubbles: true, clipboardData: new DataTransfer()});
        e.dispatchEvent(ev);
        pasteBlocked = ev.defaultPrevented;
      }
      fields.push({id, tag: e.tagName.toLowerCase(), type, name: e.name || '', elid: e.id || '', autocomplete: (e.getAttribute('autocomplete') || '').toLowerCase(),
        label: label.replace(/\s+/g, ' ').trim().slice(0, 200), required: !!e.required, maxlength: e.maxLength > 0 ? e.maxLength : 0,
        minlength: e.minLength > 0 ? e.minLength : 0, pattern: e.getAttribute('pattern') || '',
        options: e.tagName === 'SELECT' ? Array.from(e.options).map((o) => o.value) : [], pasteBlocked});
    }
    const btns = Array.from(g.root.querySelectorAll('button, input[type=submit], input[type=image]')).filter(vis);
    const submit = btns.find((b) => (b.getAttribute('type') || 'submit').toLowerCase() === 'submit' && b.tagName !== 'INPUT' || (b.type || '').toLowerCase() === 'submit') ||
      btns.find((b) => /sign ?up|register|create|join|submit|continue|save|change|update|next/i.test(b.textContent + ' ' + (b.value || '')));
    if (submit) submit.setAttribute('data-yawast-pp', gi + '-submit');
    const heading = Array.from(document.querySelectorAll('h1, h2, title')).map((h) => h.textContent).join(' ').slice(0, 300);
    out.push({index: gi, method: ((g.root.getAttribute && g.root.getAttribute('method')) || '').toUpperCase(), action: g.root.action || '',
      fields, submit: !!submit, text: (g.root.innerText || '').slice(0, 2000), heading,
      captcha: !!g.root.querySelector('.g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"]')});
  });
  return JSON.stringify(out);
})()`

// pageForms loads the page's password forms.
func pageForms(tab *browser.Tab) []form {
	var fs []form
	if raw, err := browser.Evaluate[string](tab, formsJS); err == nil {
		_ = json.Unmarshal([]byte(raw), &fs)
	}
	return fs
}

// setJS sets an input's value as a script would (React and the like see
// it), or checks a checkbox or radio button.
const setJS = `((id, v) => {
  const e = document.querySelector('[data-yawast-pp="' + id + '"]');
  if (!e) return false;
  if (e.type === 'checkbox' || e.type === 'radio') { if (!e.checked) e.click(); return true; }
  const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
  e.dispatchEvent(new Event('input', {bubbles: true}));
  e.dispatchEvent(new Event('change', {bubbles: true}));
  e.dispatchEvent(new Event('blur', {bubbles: true}));
  return true;
})`

// loosenJS lets an email field take a value that isn't an address: its
// form doesn't check it in the browser, so the server does.
const loosenJS = `((id) => {
  const e = document.querySelector('[data-yawast-pp="' + id + '"]');
  if (!e) return false;
  e.type = 'text';
  if (e.form) e.form.noValidate = true;
  return true;
})`

// validJS reports whether the password field's form passes the browser's
// own checks (true when it has no form, or doesn't ask the browser to
// check).
const validJS = `((id) => {
  const e = document.querySelector('[data-yawast-pp="' + id + '"]');
  if (!e || !e.form || e.form.noValidate) return true;
  return e.form.checkValidity();
})`

const valueLenJS = `((id) => { const e = document.querySelector('[data-yawast-pp="' + id + '"]'); return e ? [...e.value].length : -1; })`

// linesJS is the page's visible text, line by line, and the password
// fields' validation messages.
const linesJS = `JSON.stringify([...new Set((document.body ? document.body.innerText : '').split('\n').map((l) => l.trim()).filter((l) => l))]
  .concat(Array.from(document.querySelectorAll('[data-yawast-pp]')).map((e) => e.validationMessage || '').filter((m) => m)))`

func call(tab *browser.Tab, fn string, args ...any) (any, error) {
	b, _ := json.Marshal(args)
	return browser.Evaluate[any](tab, fn+"(..."+string(b)+")")
}

func lines(tab *browser.Tab) []string {
	var out []string
	if raw, err := browser.Evaluate[string](tab, linesJS); err == nil {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// filler fills a form's other fields.
type filler struct {
	email    string // the email field's value
	username string // the username field's value
	loosen   bool   // the email isn't an address: let the form send it
}

var (
	reEmail    = regexp.MustCompile(`e-?mail`)
	reUsername = regexp.MustCompile(`user.?name|\blogin\b|\buser\b|handle|nick`)
	reTerms    = regexp.MustCompile(`terms|agree|accept|\btos\b|policy|consent|conditions`)
	reFirst    = regexp.MustCompile(`first|given|fname`)
	reName     = regexp.MustCompile(`name`)
)

func letters(n int) string { return strings.ToLower(inject.Letters(n)) }

// value is what to put in a field that isn't a password.
func (fl filler) value(f field) (string, bool) {
	d := f.describe()
	switch {
	case f.Type == "checkbox":
		return "", f.Required || reTerms.MatchString(d)
	case f.Type == "radio":
		return "", true
	case f.Tag == "select":
		for _, o := range f.Options {
			if o != "" {
				return o, true
			}
		}
		return "", false
	case f.Type == "email" || reEmail.MatchString(d):
		return fl.email, true
	case reUsername.MatchString(d):
		return fl.username, true
	case f.Type == "tel":
		return "2025550123", true
	case f.Type == "number":
		return "1", true
	case f.Type == "date":
		return "1990-01-15", true
	case f.Type == "url":
		return "https://example.com", true
	case reFirst.MatchString(d):
		return "Yw" + letters(6), true
	case reName.MatchString(d):
		return "Yw" + letters(8), true
	}
	return "yw" + letters(10), true
}

// Waits.
var (
	quiet      = 200 * time.Millisecond  // the network quiet for a page to count as loaded (the form is waited for)
	formWait   = 2 * time.Second         // for a form a script draws
	submitWait = 1500 * time.Millisecond // for the page to send the form (twice as long, to confirm it won't)
	answerWait = 10 * time.Second        // for the server's answer
)

// attempt is one try of a password on a form.
type attempt struct {
	submitted bool     // the page sent the form
	checked   bool     // the browser's own checks refused it (no wait)
	before    []string // the page's text as loaded
	after     []string // and afterwards
	formAfter bool     // a password form is on the page afterwards
	kept      int      // characters the password field kept, when fewer than typed
}

// try loads the page, fills the form (the password typed key by key, so a
// maxlength applies), and submits it.
// hold says the stage holds what the page sends: once it has sent the
// form, nothing more is needed.
func try(ctx context.Context, w worker, page string, index int, fl filler, pw string, hold bool, wait time.Duration) (attempt, bool) {
	tab, tap := w.tab, w.tap
	w.armed.Store(false)
	defer w.armed.Store(false)
	var a attempt
	if err := tab.Navigate(ctx, page); err != nil {
		return a, false
	}
	// The form (a script may draw it after the page loads).
	var fs []form
	for deadline := time.Now().Add(formWait); ; {
		if fs = pageForms(tab); index < len(fs) || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if index >= len(fs) {
		return a, false
	}
	a.before = lines(tab)
	f := fs[index]
	_, pwf, confirm := f.role(page)
	if pwf == nil {
		return a, false
	}
	for _, x := range f.Fields {
		if x.isPassword() {
			if x.ID != pwf.ID && (confirm == nil || x.ID != confirm.ID) { // the current password
				_, _ = call(tab, setJS, x.ID, "Yw"+letters(10)+"7!")
			}
			continue
		}
		v, ok := fl.value(x)
		if !ok {
			continue
		}
		if fl.loosen && v == fl.email {
			_, _ = call(tab, loosenJS, x.ID)
		}
		_, _ = call(tab, setJS, x.ID, v)
	}
	typeInto := func(id, text string) error {
		fctx, cancel := context.WithTimeout(tab.Context(), 20*time.Second)
		defer cancel()
		_, err := chromedp.Run(fctx, chromedp.SendKeys(chromedp.CSS(fmt.Sprintf(`[data-yawast-pp=%q]`, id)), text))
		return err
	}
	if err := typeInto(pwf.ID, pw); err != nil {
		return a, false
	}
	if confirm != nil {
		_ = typeInto(confirm.ID, pw)
	}
	// Fewer characters than typed is a limit when typing again keeps as
	// many: a busy page loses keys too (Kimai's 53 of 64, once).
	keptLen := func() (int, bool) {
		n, err := call(tab, valueLenJS, pwf.ID)
		f, ok := n.(float64)
		return int(f), err == nil && ok
	}
	if n, ok := keptLen(); ok && n < len([]rune(pw)) {
		_, _ = call(tab, setJS, pwf.ID, "")
		if err := typeInto(pwf.ID, pw); err != nil {
			return a, false
		}
		again, ok := keptLen()
		switch {
		case !ok || again != n && again < len([]rune(pw)):
			return a, false // what was typed isn't known
		case again == n:
			a.kept = n
		}
	}
	_ = tap.Drain() // what typing sent (checks as you type)
	// A form the browser won't submit (required, pattern, minlength,
	// maxlength) is refused now: its messages are the fields'.
	if valid, err := call(tab, validJS, pwf.ID); err == nil && valid == false {
		a.checked = true
		a.after = lines(tab)
		a.formAfter = true
		return a, true
	}
	// Marks this document: a new one (the server's answer) won't have it.
	_, _ = browser.Evaluate[bool](tab, "window.__yawastPP = true")
	w.armed.Store(true)
	sctx, cancel := context.WithTimeout(tab.Context(), 10*time.Second)
	var err error
	if f.Submit {
		_, err = chromedp.Run(sctx, chromedp.Click(chromedp.CSS(fmt.Sprintf(`[data-yawast-pp="%d-submit"]`, index))))
	} else {
		_, err = chromedp.Run(sctx, chromedp.SendKeys(chromedp.CSS(fmt.Sprintf(`[data-yawast-pp=%q]`, pwf.ID)), "\r"))
	}
	cancel()
	if err != nil {
		return a, false
	}
	// Submitted: the page sent a request other than a GET.
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && !a.submitted && ctx.Err() == nil {
		for _, o := range tap.Drain() {
			if o.Method != "GET" && o.Method != "HEAD" && o.Method != "OPTIONS" && !o.WebSocket && o.Type != "Ping" {
				a.submitted = true
			}
			if hold && o.Blocked && o.Type == "Document" {
				a.submitted = true // a GET form's submission, held
			}
		}
		if !a.submitted {
			time.Sleep(150 * time.Millisecond)
		}
	}
	if hold && a.submitted {
		return a, true // sent: taken, and nothing else is wanted
	}
	if a.submitted {
		// The server's answer: a new document, loaded; or, where a script
		// sent the form, every request answered.
		for end := time.Now().Add(answerWait); time.Now().Before(end) && ctx.Err() == nil; {
			if loaded, err := browser.Evaluate[bool](tab, "!window.__yawastPP && document.readyState === 'complete'"); err == nil && loaded {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		tab.WaitIdle(ctx, quiet, answerWait)
	}
	tab.Settle(ctx)
	a.after = lines(tab)
	a.formAfter = len(pageForms(tab)) > 0
	return a, true
}

// passwordWords recognizes a line about a password's rules.
var passwordWords = regexp.MustCompile(`(?i)password|passphrase|character|upper ?case|lower ?case|capital|digit|number|numeric|symbol|special|letter|length|long|short|space|complex|contain|common|weak|strong`)

// newLines are the lines in after that aren't in any of the baselines,
// and say something about a password (and don't hold a value sent).
func newLines(after []string, baselines [][]string, sent ...string) []string {
	var out []string
	for _, l := range after {
		known := false
		for _, b := range baselines {
			if slices.Contains(b, l) {
				known = true
			}
		}
		if known || !passwordWords.MatchString(l) || len(l) > 300 {
			continue
		}
		mention := false
		for _, s := range sent {
			if s != "" && strings.Contains(l, s) {
				mention = true
			}
		}
		if !mention {
			out = append(out, l)
		}
	}
	return out
}

// Static rules, from the form's fields.
var (
	kbaField  = regexp.MustCompile(`(?i)security.?question|secret.?question|security.?answer|secret.?answer|challenge.?question|mother'?s maiden|first pet|childhood|favou?rite (?:teacher|colou?r|food|movie|book)|street you grew up|city you were born`)
	hintField = regexp.MustCompile(`(?i)password.?hint|\bhint\b|password.?reminder`)
)
