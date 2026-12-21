package browser

import (
	"context"
	"encoding/json"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// dismissModalJS marks the close control of each visible modal dialog that
// doesn't hold an element marked keep (the form being filled): a first-run
// wizard or a notice that traps the page's focus, so typing goes to it
// (Nextcloud's first-run wizard, on a new account's first pages). It
// returns how many modals it found, and marks their close controls
// data-yawast=closemodal.
const dismissModalJS = `((keep) => { const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=closemodal]').forEach(e => e.removeAttribute('data-yawast'));
  const kept = keep ? document.querySelector(keep) : null;
  const modals = Array.from(document.querySelectorAll('[aria-modal=true], dialog[open], [role=dialog]')).filter(m => vis(m) && !(kept && m.contains(kept)) &&
    !(m.parentElement && m.parentElement.closest('[aria-modal=true], dialog[open], [role=dialog]')));
  const label = b => ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.textContent || '')).replace(/\s+/g, ' ').trim();
  for (const m of modals) {
    const b = Array.from(m.querySelectorAll('button, a, [role=button]')).filter(vis).find(b =>
      /^(close|dismiss|skip|not now|later|maybe later|no,? thanks|got it|ok|×|✕|✖|x)\b/i.test(label(b)) && !/delet|remov|sign ?out|log ?out/i.test(label(b)));
    if (b) b.setAttribute('data-yawast', 'closemodal');
  }
  return modals.length; })`

// dismissModals closes the modal dialogs over the page that don't hold the
// element keep selects: with their close control, or the Escape key.
func (t *Tab) dismissModals(ctx context.Context, keep string) {
	for range 3 {
		n, err := Evaluate[int](t, dismissModalJS+"("+jsString(keep)+")")
		if err != nil || n == 0 {
			return
		}
		if !t.clickMarked(ctx, "closemodal") {
			tctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
			_ = chromedp.Do(tctx, chromedp.KeyEvent(kb.Escape))
			cancel()
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// jsString is s as a JavaScript string literal.
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
