package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Held is a request a page sent, held in the browser before it left, and
// the cookies the browser had for its URL.
type Held struct {
	Method, URL string
	Header      http.Header // as the page sent it, without Host, Cookie, and the like
	Body        []byte
	Cookie      string
}

// ErrNotSent reports that submitting sent no request to hold.
var ErrNotSent = errors.New("browser: the page sent no request to hold")

// HoldSubmit runs submit, which makes the page send a request, and holds
// the first request hold accepts: it's answered in the browser with an
// empty 200 and never reaches the site. The caller sends it (changed) on
// its own; the page's tokens and cookies come with it, fresh.
func (t *Tab) HoldSubmit(ctx context.Context, submit func() error, hold func(Outbound) bool, wait time.Duration) (*Held, error) {
	var mu sync.Mutex
	var held *Outbound
	got := make(chan struct{})
	tap, err := t.StartTap(func(o Outbound) bool {
		if !hold(o) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if held != nil {
			return false
		}
		c := o
		held = &c
		close(got)
		return true
	})
	if err != nil {
		return nil, err
	}
	defer tap.Stop()
	if err := submit(); err != nil {
		return nil, err
	}
	select {
	case <-got:
	case <-time.After(wait):
		return nil, ErrNotSent
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	mu.Lock()
	o := *held
	mu.Unlock()
	return t.HeldFrom(o), nil
}

// HeldFrom makes a request the tab's tap held into one the caller can send,
// with the cookies the browser has for its URL now.
func (t *Tab) HeldFrom(o Outbound) *Held {
	h := &Held{Method: o.Method, URL: o.URL, Header: http.Header{}, Body: o.Body}
	if u, err := url.Parse(o.URL); err == nil {
		h.Cookie, _, _ = t.Cookies(u)
	}
	for k, v := range o.Headers {
		switch strings.ToLower(k) {
		case "host", "cookie", "content-length", "connection", "accept-encoding":
			continue
		}
		h.Header.Set(k, v)
	}
	return h
}

// SubmitRequest reports whether o is what submitting a form on site sends:
// a request to site's host that isn't a GET (or a page load whose URL holds
// marker, for a form sent with GET).
func SubmitRequest(o Outbound, site, marker string) bool {
	u, err := url.Parse(o.URL)
	if err != nil || !strings.EqualFold(u.Hostname(), site) {
		return false
	}
	switch o.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return o.Type == "Document" && marker != "" && (strings.Contains(o.URL, marker) || strings.Contains(o.URL, url.QueryEscape(marker)))
	}
	return true
}

// fillFormJS finds the form whose inputs include every name given, sets
// the values given by name (text inputs and text areas typed in; a select
// set to the value if it has it; boxes and radios checked when the value
// isn't empty), with input and change events, and submits it.
const fillFormJS = `((names, values) => {
  const f = Array.from(document.querySelectorAll('form')).find(f => names.every(n => f.elements.namedItem(n)));
  if (!f) return 'no form';
  for (const [name, v] of Object.entries(values)) {
    let el = f.elements.namedItem(name);
    if (!el) continue;
    if (typeof RadioNodeList !== 'undefined' && el instanceof RadioNodeList) {
      const items = Array.from(el);
      if (items.length && (items[0].type === 'radio' || items[0].type === 'checkbox')) { if (v !== '' && !items.some(r => r.checked)) items[0].click(); continue; }
      el = items[0];
    }
    if (el.type === 'checkbox' || el.type === 'radio') { if (v !== '' && !el.checked) el.click(); continue; }
    if (el.tagName === 'SELECT') { if (Array.from(el.options).some(o => o.value === v)) el.value = v; }
    else { el.focus(); el.value = v; }
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  }
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const b = Array.from(f.querySelectorAll('button, input[type=submit]')).filter(b => vis(b) && (b.type || 'submit') === 'submit')[0];
  if (b) b.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit();
  return '';
})`

// FillForm fills the form on the page that has inputs of every name given
// with values (by name; see fillFormJS) and submits it. It doesn't wait for
// the page to settle: the caller may be holding the request (HoldSubmit).
func (t *Tab) FillForm(names []string, values map[string]string) error {
	n, _ := json.Marshal(names)
	v, _ := json.Marshal(values)
	res, err := Evaluate[string](t, fillFormJS+`(`+string(n)+`, `+string(v)+`)`)
	if err != nil {
		return err
	}
	if res != "" {
		return errors.New("browser: " + res + " with the fields " + strings.Join(names, ", "))
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	return nil
}
