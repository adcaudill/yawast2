package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"time"
)

// A FormTester tries values in a page's form to learn what the page's own
// checks take: every request but GETs is held in the browser while a try
// runs, so nothing the form sends reaches the site. A held request is
// answered 204 (No Content), which leaves the page as it is, ready for
// the next try.
type FormTester struct {
	tab   *Tab
	tap   *Tap
	armed atomic.Bool
	index int
}

// FormField is an input a person can fill in, in a form on the page.
type FormField struct {
	// Key names the field for Set: its name, or, without one, its id
	// ("#id") or its place in the form ("@3").
	Key         string `json:"key"`
	Name        string `json:"name"`
	Tag         string `json:"tag"`
	Type        string `json:"type"`
	Placeholder string `json:"placeholder"`
	Value       string `json:"value"`
	Required    bool   `json:"required"`
	Editable    bool   `json:"editable"`
}

// NewFormTester returns a tester for the page's index'th form.
func (t *Tab) NewFormTester(index int) (*FormTester, error) {
	ft := &FormTester{tab: t, index: index}
	tap, err := t.startTap(func(o Outbound) bool {
		return ft.armed.Load() && o.Method != http.MethodGet && o.Method != http.MethodHead && o.Method != http.MethodOptions
	}, http.StatusNoContent)
	if err != nil {
		return nil, err
	}
	ft.tap = tap
	return ft, nil
}

// Close stops holding requests.
func (ft *FormTester) Close() { ft.tap.Stop() }

// formJS begins the scripts here: f is the form, and inputs its fields by
// key.
const formJS = `((i, arg) => {
  const f = document.querySelectorAll('form')[i];
  if (!f) return null;
  const shown = (e) => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const inputs = new Map();
  let n = 0;
  for (const e of f.elements) {
    if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(e.tagName)) continue;
    const at = n++;
    if (['hidden', 'submit', 'button', 'reset', 'image', 'file'].includes((e.type || '').toLowerCase())) continue;
    const key = e.name || (e.id ? '#' + e.id : '@' + at);
    if (!inputs.has(key)) inputs.set(key, []);
    inputs.get(key).push(e);
  }
`

const formFieldsJS = formJS + `
  const out = [];
  for (const [key, es] of inputs) {
    const e = es[0];
    out.push({key, name: e.name || '', tag: e.tagName.toLowerCase(), type: (e.type || 'text').toLowerCase(), value: e.value || '',
      placeholder: (e.getAttribute('placeholder') || '').trim().slice(0, 80), required: es.some((x) => x.required),
      editable: shown(e) && !e.disabled && !e.readOnly});
  }
  return JSON.stringify(out);
})`

// Fields are the form's fields.
func (ft *FormTester) Fields() ([]FormField, error) {
	raw, err := Evaluate[string](ft.tab, ft.call(formFieldsJS, nil))
	if err != nil {
		return nil, err
	}
	var out []FormField
	err = json.Unmarshal([]byte(raw), &out)
	return out, err
}

// setFormJS sets each field given as a person would: by the element's own
// setter, so that a framework keeping the value itself (React) sees it,
// with the events its scripts listen for.
const setFormJS = formJS + `
  for (const [key, v] of Object.entries(arg)) {
    const es = inputs.get(key);
    if (!es) continue;
    const e = es[0], type = (e.type || '').toLowerCase();
    if (type === 'radio' || type === 'checkbox') {
      const pick = es.find((x) => x.value === v && !x.disabled) || es.find((x) => !x.disabled);
      if (pick && !es.some((x) => x.checked)) pick.click();
      continue;
    }
    if (e.disabled || e.readOnly || e.value === v) continue;
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    if (e.tagName === 'SELECT' && !Array.from(e.options).some((o) => o.value === v)) continue;
    e.focus();
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
    for (const ev of ['input', 'keyup', 'change', 'blur', 'focusout']) e.dispatchEvent(new Event(ev, {bubbles: ev !== 'blur'}));
  }
  return '';
})`

// pressFormJS presses the form's submit button (one that doesn't read as
// clearing, deleting, or cancelling), or submits it as Enter does.
const pressFormJS = formJS + `
  const bs = Array.from(f.elements).concat(Array.from(f.querySelectorAll('input[type=image], [role=button]')))
    .filter((b) => (b.tagName === 'BUTTON' || b.tagName === 'INPUT' && ['submit', 'image'].includes(b.type) || b.getAttribute('role') === 'button') && shown(b));
  const text = (b) => ((b.textContent || '') + ' ' + (b.value || '') + ' ' + (b.name || '')).toLowerCase();
  const bad = /delete|remove|clear|cancel|reset|discard|back|close|search|preview/;
  const b = bs.find((b) => (b.type || '').toLowerCase() === 'submit' && !bad.test(text(b))) ||
    bs.find((b) => !bad.test(text(b)) && /submit|send|save|create|add|continue|next|book|post|apply|update|reserve|order/.test(text(b)));
  if (b) { if (b.disabled) return 'disabled'; b.click(); return 'pressed'; }
  if (bs.length || !f.requestSubmit) return 'none';
  f.requestSubmit();
  return 'pressed';
})`

// releaseJS lets the form be pressed again: many pages disable the button
// once it's pressed, against a second click.
const releaseJS = formJS + `
  for (const b of f.elements) if (b.disabled && (b.tagName === 'BUTTON' || ['submit', 'image'].includes(b.type))) b.disabled = false;
  return '';
})`

const flaggedJS = formJS + `
  const out = [];
  const mark = /(?:^|[-_\s])(?:error|errors|invalid|danger|has-error|is-invalid|input-validation-error|ng-invalid)(?:$|[-_\s])/i;
  for (const [key, es] of inputs) {
    const e = es[0];
    if (!shown(e) && e.type !== 'checkbox') continue;
    let bad = es.every((x) => x.willValidate && !x.validity.valid) || e.getAttribute('aria-invalid') === 'true' || mark.test(e.className || '');
    // Marks on what holds the field alone.
    for (let p = e.parentElement, d = 0; !bad && p && p !== f && d < 3; p = p.parentElement, d++) {
      if (p.querySelectorAll('input:not([type=hidden]), select, textarea').length > es.length) break;
      bad = mark.test(typeof p.className === 'string' ? p.className : '');
    }
    if (bad) out.push(key);
  }
  return JSON.stringify(out);
})`

func (ft *FormTester) call(js string, arg any) string {
	i, _ := json.Marshal(ft.index)
	a, _ := json.Marshal(arg)
	return js + "(" + string(i) + ", " + string(a) + ")"
}

// Flagged are the keys of the fields the page marks as wrong: by the
// browser's own checks, aria-invalid, or the classes scripts add.
func (ft *FormTester) Flagged() []string {
	var out []string
	if raw, err := Evaluate[string](ft.tab, ft.call(flaggedJS, nil)); err == nil {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// ErrNoSubmit reports a form with no button to submit it with.
var ErrNoSubmit = errors.New("browser: the form has no submit button")

// Try sets values, submits the form, and returns the requests it would
// have sent, or none when the page refused the values. It waits up to
// patience for the first one.
func (ft *FormTester) Try(ctx context.Context, values map[string]string, patience time.Duration) ([]Outbound, error) {
	_ = ft.tap.Drain()
	ft.armed.Store(true)
	defer ft.armed.Store(false)
	if _, err := Evaluate[*string](ft.tab, ft.call(setFormJS, values)); err != nil {
		return nil, err
	}
	res, err := Evaluate[*string](ft.tab, ft.call(pressFormJS, nil))
	if err != nil {
		return nil, err
	}
	switch {
	case res == nil || *res == "none":
		return nil, ErrNoSubmit
	case *res == "disabled":
		return nil, nil // the page won't let it be pressed
	}
	var out []Outbound
	held := func() bool {
		for _, o := range ft.tap.Drain() {
			if o.Blocked {
				out = append(out, o)
			}
		}
		return len(out) > 0
	}
	for deadline := time.Now().Add(patience); time.Now().Before(deadline) && ctx.Err() == nil; {
		if held() {
			time.Sleep(60 * time.Millisecond) // another sent with it
			held()
			_, _ = Evaluate[*string](ft.tab, ft.call(releaseJS, nil))
			return out, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return out, ctx.Err()
}
