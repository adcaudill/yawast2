package discovery

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// A single-page application's forms send their data from script (a JSON
// request to its API) rather than as a form: what they send is only known
// by submitting them. At --level intrusive, render fills each form on a
// page and submits it with every request but GETs held in the browser:
// what the form would send is recorded and never leaves, and becomes an
// injection point, with its real fields. Forms the safety filter holds,
// and those with a password input (sign-in, registration, changing a
// password), aren't submitted.

// maxHeldForms bounds the forms submitted.
const maxHeldForms = 150

// fillFormJS fills the visible fields of the index'th form (as a person
// would, firing the events frameworks listen for) and presses its submit
// button. It returns "" when the form has no enabled submit control.
const fillFormJS = `((i) => {
  // A link that submits the form (OpenEMR's reports: a Refresh link that
  // sets hidden fields first).
  const submitLink = (f, vis) => {
    const code = (a) => (a.getAttribute('onclick') || '') + ' ' + (/^javascript:/i.test(a.getAttribute('href') || '') ? a.getAttribute('href') : '');
    const as = Array.from(f.querySelectorAll('a[onclick], a[href^="javascript:" i], [role=button][onclick], span[onclick]')).filter(vis)
      .filter(a => /submit\b[^;]*\(/i.test(code(a)) && !/confirm\s*\(/.test(code(a)) && !/cancel|close|back|reset|clear|delete|remove/i.test(a.textContent));
    return as.find(a => /submit|send|save|search|refresh|run|\bgo\b|apply|show|filter/i.test(a.textContent)) || as[0] || null;
  };
  const f = document.querySelectorAll('form')[i];
  if (!f) return '';
  const shown = (e) => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  // A form on a page the app isn't showing (WebGoat shows a lesson a page
  // at a time) is filled in all the same: only fields hidden in a form
  // that's shown are left out.
  const vis = shown(f) ? shown : (e) => (e.type || '').toLowerCase() !== 'hidden';
  const set = (e, v) => {
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const d = Object.getOwnPropertyDescriptor(proto, 'value');
    if (d && d.set) d.set.call(e, v); else e.value = v;
    e.dispatchEvent(new Event('input', {bubbles: true}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
    e.dispatchEvent(new Event('blur', {bubbles: true}));
  };
  for (const e of f.querySelectorAll('input, textarea, select')) {
    if (!vis(e) || e.disabled || e.readOnly) continue;
    const t = (e.type || 'text').toLowerCase();
    if (e.tagName === 'SELECT') {
      const o = Array.from(e.options).find(o => o.value && !o.disabled && o.text.trim()) ||
        Array.from(e.options).find(o => o.value && !o.disabled);
      if (o) { e.value = o.value; e.dispatchEvent(new Event('change', {bubbles: true})); }
      continue;
    }
    if (t === 'checkbox' || t === 'radio') { if (!e.checked) e.click(); continue; }
    if (t === 'file') {
      // A small file of a type the input accepts (an upload library sends
      // it only once one is chosen): its request is held like the rest.
      const acc = (e.accept || '').split(',').map(x => x.trim()).filter(Boolean);
      const ext = (acc.find(a => a.startsWith('.')) || '.txt');
      const mime = {'.pdf': 'application/pdf', '.zip': 'application/zip', '.png': 'image/png', '.jpg': 'image/jpeg',
        '.gif': 'image/gif', '.xml': 'application/xml', '.csv': 'text/csv'}[ext] ||
        (acc.find(a => a.includes('/') && !a.includes('*')) || 'text/plain');
      try {
        const dt = new DataTransfer();
        dt.items.add(new File(['yawast'], 'yawast' + ext, {type: mime}));
        e.files = dt.files;
        e.dispatchEvent(new Event('change', {bubbles: true}));
      } catch (err) {}
      continue;
    }
    if (['hidden', 'submit', 'button', 'reset', 'image', 'password'].includes(t)) continue;
    if (e.value && e.checkValidity()) continue; // what the page suggests
    const first = {email: 'yawast@example.com', number: '1', range: '1', tel: '5555550100', url: 'https://example.com/',
      date: '2026-01-15'}[t] || (e.maxLength > 0 && e.maxLength < 6 ? '1' : 'yawast');
    // The field's own rules (pattern, type) decide: the first value it takes.
    for (const v of [first, '1', 'yawast1', 'yawast@example.com', 'https://example.com/', '2026-01-15', '5555550100']) {
      set(e, v);
      if (e.checkValidity()) break;
    }
  }
  // Material's select (mat-select) opens a list: the first option.
  const bs = Array.from(f.querySelectorAll('button, input[type=submit], input[type=image], input[type=button]')).filter(vis);
  const b = bs.find(b => ['submit', 'image'].includes((b.type || '').toLowerCase())) ||
    bs.find(b => /submit|send|save|create|add|continue|next|place|confirm|search|login|log in|sign in|\bgo\b|\bok\b|apply|check|test|run|update/i.test(b.textContent + ' ' + (b.value || ''))) ||
    (bs.length === 1 && !/cancel|close|back|reset|clear|delete|remove/i.test(bs[0].textContent + ' ' + (bs[0].value || '')) ? bs[0] : null) ||
    submitLink(f, vis);
  if (!b) return '';
  if (b.disabled) return 'disabled';
  b.click();
  return 'pressed';
})`

// outboundRequest is a held request as the renderer records them.
func outboundRequest(o browser.Outbound, page string) browser.Request {
	ct := ""
	for k, v := range o.Headers {
		if strings.EqualFold(k, "Content-Type") {
			ct = v
		}
	}
	return browser.Request{Method: o.Method, URL: o.URL, ContentType: ct, Body: string(o.Body), Headers: o.Headers, Page: page}
}

// submitForms submits the page's forms with their requests held, and
// returns what they would have sent.
func (r *renderRun) submitForms(ctx context.Context, tap *browser.Tap, hold *atomic.Bool, page *url.URL, html string) []browser.Request {
	_, forms := htmlx.Parse(page, []byte(html))
	var out []browser.Request
	for i, f := range forms {
		if r.heldForms >= maxHeldForms || ctx.Err() != nil {
			break
		}
		password := false
		for _, fld := range f.Fields {
			password = password || fld.Type == "password"
		}
		if password || inject.FormHazard(f).Found() {
			continue
		}
		k := page.Path + "#" + page.Fragment + "|" + strconv.Itoa(i)
		if r.submitted[k] {
			continue
		}
		r.submitted[k] = true
		_ = tap.Drain()
		hold.Store(true)
		res, err := browser.Evaluate[string](r.tab, fillFormJS+"("+strconv.Itoa(i)+")")
		r.env.Log.Debug("form submitted with requests held", "page", page.String(), "form", i, "result", res, "err", err)
		if err != nil || res != "pressed" {
			hold.Store(false)
			continue
		}
		r.heldForms++
		r.tab.Settle(ctx)
		time.Sleep(300 * time.Millisecond)
		hold.Store(false)
		for _, o := range tap.Drain() {
			if !o.Blocked || o.WebSocket {
				continue
			}
			out = append(out, outboundRequest(o, page.String()))
		}
	}
	return out
}

// heldRequests describes the requests held, for the debug log.
func heldRequests(reqs []browser.Request) string {
	var parts []string
	for _, r := range reqs {
		b, _ := json.Marshal(r.Body)
		parts = append(parts, r.Method+" "+r.URL+" "+string(b))
	}
	return strings.Join(parts, "; ")
}
