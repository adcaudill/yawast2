package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// Step is one step of a scripted sign-in (see auth.ScriptStep).
type Step struct {
	Type       string // navigate, click, doubleClick, change, keyDown, waitForElement, waitForExpression
	URL        string
	Selectors  [][]string
	Value      string
	Key        string
	Expression string
	Timeout    time.Duration
}

// DefaultStepTimeout is how long a step waits for its element or
// expression.
const DefaultStepTimeout = 10 * time.Second

// findStepJS marks the first element any of the selector chains finds
// (data-yawast-step), preferring a visible one. A chain goes from an
// ancestor to the element; each link searches the previous one's shadow
// root if it has one, or the element itself. Links are CSS, or
// aria/<name> (an accessible name: a label, aria-label, text, placeholder,
// alt, or title, with an optional [role="..."]), xpath/<expression>,
// text/<text> (the smallest element holding it), or pierce/<css> (through
// every shadow root), as Chrome's Recorder writes them.
const findStepJS = `((chains) => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const all = root => {
    const out = [];
    const walk = r => { for (const e of r.querySelectorAll('*')) { out.push(e); if (e.shadowRoot) walk(e.shadowRoot); } };
    walk(root);
    return out;
  };
  // The last step's mark, in shadow roots too.
  all(document).forEach(e => e.removeAttribute('data-yawast-step'));
  const nameOf = e => {
    const labels = e.labels ? Array.from(e.labels).map(l => l.textContent.trim()).join(' ') : '';
    return [e.getAttribute('aria-label'), labels, e.getAttribute('placeholder'), e.getAttribute('alt'), e.getAttribute('title'),
      ['BUTTON', 'A', 'LABEL', 'H1', 'H2', 'H3', 'OPTION', 'SUMMARY'].includes(e.tagName) || e.getAttribute('role') ? e.textContent.trim() : '',
      e.tagName === 'INPUT' && ['submit', 'button'].includes(e.type) ? e.value : ''].filter(Boolean).map(s => s.replace(/\s+/g, ' ').trim());
  };
  const roleOf = e => e.getAttribute('role') || ({BUTTON: 'button', A: 'link', SELECT: 'combobox', TEXTAREA: 'textbox'}[e.tagName]) ||
    (e.tagName === 'INPUT' ? ({submit: 'button', button: 'button', checkbox: 'checkbox', radio: 'radio'}[e.type] || 'textbox') : '');
  const candidates = (root, sel) => {
    if (sel.startsWith('aria/')) {
      let name = sel.slice(5), role = '';
      const m = name.match(/^(.*)\[role="([^"]*)"\]$/);
      if (m) { name = m[1]; role = m[2]; }
      return all(root).filter(e => nameOf(e).includes(name) && (!role || roleOf(e) === role));
    }
    if (sel.startsWith('xpath/')) {
      const r = document.evaluate(sel.slice(6), root.nodeType ? root : document, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
      const out = []; for (let i = 0; i < r.snapshotLength; i++) out.push(r.snapshotItem(i)); return out;
    }
    if (sel.startsWith('text/')) {
      const t = sel.slice(5);
      const hits = all(root).filter(e => e.textContent && e.textContent.includes(t));
      const leaves = hits.filter(e => !hits.some(o => o !== e && e.contains(o)));
      // The element whose text is t before one that only mentions it (a
      // heading asking "Allow Portal ...?" before the Allow button), and a
      // control before other text.
      const score = e => (e.textContent.trim() === t ? 0 : 2) + (e.matches('button, a, [role=button], input, label, summary') ? 0 : 1);
      return leaves.sort((x, y) => score(x) - score(y));
    }
    if (sel.startsWith('pierce/')) return all(root).filter(e => e.matches(sel.slice(7)));
    try { return Array.from(root.querySelectorAll(sel)); } catch (e) { return []; }
  };
  for (const chain of chains) {
    let roots = [document];
    chain.forEach((sel, i) => {
      if (!roots.length) return;
      const next = [];
      for (const r of roots) for (const e of candidates(r, sel)) next.push(e);
      // An ancestor link: the next searches its shadow root, if it has one.
      roots = i < chain.length - 1 ? next.map(e => e.shadowRoot || e) : next;
    });
    if (!roots.length) continue;
    const pick = roots.find(vis) || roots[0];
    pick.setAttribute('data-yawast-step', '1');
    return JSON.stringify({found: true, password: pick.tagName === 'INPUT' && pick.type === 'password', select: pick.tagName === 'SELECT',
      editable: pick.isContentEditable});
  }
  return JSON.stringify({found: false});
})`

type stepTarget struct {
	Found, Password, Select, Editable bool
}

// findStep waits up to timeout for one of the selector chains to find an
// element, and marks it.
func (t *Tab) findStep(ctx context.Context, chains [][]string, timeout time.Duration) (stepTarget, error) {
	arg, _ := json.Marshal(chains)
	deadline := time.Now().Add(timeout)
	for {
		raw, err := Evaluate[string](t, findStepJS+"("+string(arg)+")")
		var st stepTarget
		if err == nil && json.Unmarshal([]byte(raw), &st) == nil && st.Found {
			return st, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return stepTarget{}, fmt.Errorf("no element matches %s", describeChains(chains))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func describeChains(chains [][]string) string {
	var out []string
	for _, c := range chains {
		out = append(out, strings.Join(c, " >> "))
		if len(out) == 3 {
			break
		}
	}
	return strings.Join(out, ", or ")
}

// keyFor is how chromedp types a Recorder key name.
func keyFor(name string) string {
	switch name {
	case "Enter":
		return kb.Enter
	case "Tab":
		return kb.Tab
	case "Escape":
		return kb.Escape
	case "Backspace":
		return kb.Backspace
	case "ArrowDown":
		return kb.ArrowDown
	case "ArrowUp":
		return kb.ArrowUp
	case "Space", " ":
		return " "
	}
	return name
}

// ScriptResult is what replaying a script did, besides the attempt.
type ScriptResult struct {
	// Literal are values typed into password inputs that named none of
	// the account's (${password}): a password kept in the recording.
	Literal []string
}

// markedJS finds the element findStep marked, in shadow roots too.
const markedJS = `(() => { const find = r => { const e = r.querySelector('[data-yawast-step]'); if (e) return e;
  for (const h of r.querySelectorAll('*')) if (h.shadowRoot) { const f = find(h.shadowRoot); if (f) return f; } return null; }; return find(document); })()`

// clickStep clicks the marked element as a person would: a real mouse
// click at its middle, after scrolling it into view. One with no size, or
// one the click can't land on, is clicked from the page's script.
func (t *Tab) clickStep(double bool, timeout time.Duration) error {
	raw, err := Evaluate[string](t, `(() => { const e = `+markedJS+`; if (!e) return '';
  e.scrollIntoView({block: 'center', inline: 'center'}); const r = e.getBoundingClientRect();
  return JSON.stringify({x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height}); })()`)
	if err != nil || raw == "" {
		return fmt.Errorf("the element went away")
	}
	var box struct{ X, Y, W, H float64 }
	if err := json.Unmarshal([]byte(raw), &box); err != nil {
		return err
	}
	// What the click would land on is the element, or inside it.
	hit, _ := Evaluate[bool](t, fmt.Sprintf(`(() => { const e = %s; let h = document.elementFromPoint(%f, %f);
  while (h && h.shadowRoot && h.shadowRoot.elementFromPoint) { const d = h.shadowRoot.elementFromPoint(%f, %f); if (!d || d === h) break; h = d; }
  return !!h && (h === e || e.contains(h)); })()`, markedJS, box.X, box.Y, box.X, box.Y))
	if box.W > 0 && box.H > 0 && hit {
		opts := []chromedp.MouseOption{}
		if double {
			opts = append(opts, chromedp.ClickCount(2))
		}
		tctx, cancel := context.WithTimeout(t.ctx, timeout)
		defer cancel()
		if err := chromedp.Do(tctx, chromedp.MouseClickXY(box.X, box.Y, opts...)); err == nil {
			return nil
		}
	}
	_, err = Evaluate[bool](t, `(() => { const e = `+markedJS+`; if (!e) return false; e.click(); return true; })()`)
	return err
}

// RunSteps replays steps on the tab, as a person would (real clicks and
// key events), each waiting for its element and the page settling after
// it, and returns what the sign-in did, as SubmitLogin does. resolve turns
// a navigate step's URL into an absolute one; expand fills a value's
// references to the account (${password}). Requests made before the call
// are discarded.
func (t *Tab) RunSteps(ctx context.Context, steps []Step, resolve func(string) string, expand func(string) (string, error)) (*LoginAttempt, ScriptResult, error) {
	var res ScriptResult
	t.Requests()
	first, _ := Evaluate[string](t, "location.href")
	t.mu.Lock()
	t.captureDocuments = true
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureDocuments = false; t.mu.Unlock() }()
	a := &LoginAttempt{Steps: len(steps), Filled: []string{first}}
	settle := func() {
		t.mu.Lock()
		t.last = time.Now()
		t.mu.Unlock()
		t.Settle(ctx)
		a.Requests = append(a.Requests, t.Requests()...)
	}
	for i, st := range steps {
		if err := ctx.Err(); err != nil {
			return nil, res, err
		}
		timeout := st.Timeout
		if timeout <= 0 {
			timeout = DefaultStepTimeout
		}
		fail := func(err error) (*LoginAttempt, ScriptResult, error) {
			return nil, res, fmt.Errorf("step %d (%s): %w", i+1, st.Type, err)
		}
		if t.pool.cfg.Account != nil && (st.Type == "navigate" || st.Type == "click" || st.Type == "doubleClick" || st.Type == "keyDown") {
			if err := t.pool.cfg.Account(ctx); err != nil {
				return nil, res, err
			}
		}
		switch st.Type {
		case "navigate":
			if err := t.Navigate(ctx, resolve(st.URL)); err != nil {
				return fail(err)
			}
			a.Requests = append(a.Requests, t.Requests()...)
		case "click", "doubleClick":
			if _, err := t.findStep(ctx, st.Selectors, timeout); err != nil {
				return fail(err)
			}
			if err := t.clickStep(st.Type == "doubleClick", timeout); err != nil {
				return fail(err)
			}
			settle()
		case "change":
			target, err := t.findStep(ctx, st.Selectors, timeout)
			if err != nil {
				return fail(err)
			}
			v, err := expand(st.Value)
			if err != nil {
				return fail(err)
			}
			if target.Password && !strings.Contains(st.Value, "${") && v != "" {
				res.Literal = append(res.Literal, v)
			}
			if here, err := Evaluate[string](t, "location.href"); err == nil && a.Filled[len(a.Filled)-1] != here {
				a.Filled = append(a.Filled, here)
			}
			if target.Select {
				js, _ := json.Marshal(v)
				if _, err := Evaluate[bool](t, `((v) => { const e = document.querySelector('[data-yawast-step]'); e.value = v;
  e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); return true; })(`+string(js)+`)`); err != nil {
					return fail(err)
				}
				continue
			}
			// Focused and cleared from the page's script (it may be in a
			// shadow root, which a selector from the document can't
			// reach), then typed with real key events.
			focus := `(() => { const e = ` + markedJS + `; if (!e) return false; e.focus(); if (e.isContentEditable) e.textContent = ''; else ` + clearInput + `(e);
  e.dispatchEvent(new Event('input', {bubbles: true})); return true; })()`
			if ok, err := Evaluate[bool](t, focus); err != nil || !ok {
				return fail(fmt.Errorf("the element went away"))
			}
			tctx, cancel := context.WithTimeout(t.ctx, timeout)
			err = chromedp.Do(tctx, chromedp.KeyEvent(v))
			cancel()
			if err != nil {
				return fail(err)
			}
		case "keyDown":
			if err := chromedp.Do(t.ctx, chromedp.KeyEvent(keyFor(st.Key))); err != nil {
				return fail(err)
			}
			settle()
		case "waitForElement":
			if _, err := t.findStep(ctx, st.Selectors, timeout); err != nil {
				return fail(err)
			}
		case "waitForExpression":
			deadline := time.Now().Add(timeout)
			for {
				ok, err := Evaluate[bool](t, "!!("+st.Expression+")")
				if err == nil && ok {
					break
				}
				if time.Now().After(deadline) || ctx.Err() != nil {
					return fail(fmt.Errorf("%s never became true", st.Expression))
				}
				time.Sleep(200 * time.Millisecond)
			}
		default:
			return fail(fmt.Errorf("can't replay %q steps", st.Type))
		}
	}
	settle()
	t.observeEnd(a)
	a.PasswordSent = true
	return a, res, nil
}
