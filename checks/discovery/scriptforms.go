package discovery

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ScriptedForms{}) }

// maxScriptedForms bounds the forms pressed, and scriptedTabs how many are
// at a time.
const (
	maxScriptedForms = 1000
	scriptedTabs     = 6
)

// ScriptedForms presses the forms that a page's script sends, on pages the
// server renders: a form with a button that runs a script, one with an
// onsubmit handler, or one without an action. Read as HTML such a form says
// little of its request: the script may send another one, put a field in a
// header or a cookie, or make what the user typed the name of a parameter.
// Everything a form sends once its button is pressed is held in the browser
// and never leaves; what was held becomes injection points. Forms the
// safety filter holds, and those with a password, aren't pressed.
// (discovery.render does the same on pages the browser renders.)
type ScriptedForms struct{}

func (ScriptedForms) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.scripted-forms",
		Name: "Forms sent by a script",
		Description: "Fills in the forms that a page's script sends, and presses their button in headless Chrome with every " +
			"request held in the browser, to find the parameters, headers, cookies, and parameter names the script fills in. " +
			"What the forms send doesn't reach the site; a cookie's own value is then sent to learn how it is read.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Intrusive,
		After:         []string{"discovery.render"},
		Tags:          []string{"discovery", "browser"},
		Observes:      []string{"injection.scripted-forms"},
	}
}

type scriptedPage struct {
	url   *url.URL
	forms []int // the forms to press, by index
}

// sentByScript reports whether a form's request may not be the one its HTML
// describes.
func sentByScript(f htmlx.Form) bool {
	return f.Button || f.OnSubmit || (!f.ActionSet && len(f.Fields) > 0)
}

func (ScriptedForms) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.Render == "never" {
		return nil
	}
	seen := map[string]bool{}
	var held facts.Held
	var todo []scriptedPage
	total := 0
	for _, ex := range facts.SortedPages(env.KB) {
		if !isHTML(ex) || ex.Response.StatusCode >= 300 || !sameOrigin(env.Target, ex.Request.URL) || !hasScript(ex) ||
			htmlx.ClientRendered(ex.Body).Needed { // discovery.render's
			continue
		}
		_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
		pg := scriptedPage{url: ex.Request.URL}
		for i, f := range forms {
			if !sentByScript(f) || hasPassword(f) || seen[formKey(f)] {
				continue
			}
			seen[formKey(f)] = true
			if held.Hold(env, f.Method, f.Action.Path, inject.PageFormHazard(ex.Request.URL, f)) {
				continue
			}
			total++
			if total <= maxScriptedForms {
				pg.forms = append(pg.forms, i)
			}
		}
		if len(pg.forms) > 0 {
			todo = append(todo, pg)
		}
	}
	held.Note(env, "were not pressed")
	if len(todo) == 0 {
		return nil
	}
	if total > maxScriptedForms {
		env.Note(strconv.Itoa(total-maxScriptedForms) + " of the " + strconv.Itoa(total) + " forms that a script sends weren't pressed (the limit is " +
			strconv.Itoa(maxScriptedForms) + "): what their scripts put in headers, cookies, and other requests wasn't tested")
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("the site has " + strconv.Itoa(total) + " forms that a script sends; install Chrome or Chromium, or set --browser, " +
			"to find what they send")
		return nil
	}
	var mu sync.Mutex
	var found []inject.Point
	pages := make(chan scriptedPage)
	var wg sync.WaitGroup
	for range min(scriptedTabs, len(todo)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			press(ctx, env, pool, pages, func(pts []inject.Point) {
				mu.Lock()
				found = append(found, pts...)
				mu.Unlock()
			})
		}()
	}
	for _, pg := range todo {
		select {
		case pages <- pg:
		case <-ctx.Done():
		}
	}
	close(pages)
	wg.Wait()
	sort.SliceStable(found, func(i, j int) bool { return found[i].Key() < found[j].Key() })
	set := newPointSet(env)
	set.add(found...)
	set.held.Note(env, "were not tested")
	for i := range set.list {
		if set.list[i].Location == inject.LocCookie {
			set.list[i] = unescaped(ctx, env, set.list[i])
		}
	}
	engine.Append(env.KB, facts.Points, set.list...)
	var items []string
	for _, p := range set.list {
		items = append(items, string(p.Location)+" "+p.Name+" @ "+p.Method+" "+p.URL.Path)
	}
	if len(items) > 0 {
		env.Observe(finding.Observation{Kind: "injection.scripted-forms", Subject: env.Target.String(), Items: items[:min(len(items), maxPointItems)],
			Data: map[string]string{"forms": strconv.Itoa(min(total, maxScriptedForms)), "source": "what the forms' scripts would send, held in the browser"}})
	}
	return ctx.Err()
}

func hasScript(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(string(ex.Body)), "<script")
}

func hasPassword(f htmlx.Form) bool {
	for _, fld := range f.Fields {
		if fld.Type == "password" {
			return true
		}
	}
	return false
}

// typedJS returns the values of the index'th form's text fields.
const typedJS = `((i) => {
  const f = document.querySelectorAll('form')[i];
  return f ? Array.from(f.querySelectorAll('input, textarea')).filter(e =>
    !['hidden', 'submit', 'button', 'reset', 'image', 'password', 'checkbox', 'radio', 'file'].includes((e.type || 'text').toLowerCase()))
    .map(e => e.value).filter(v => v) : [];
})`

// scriptButtonsJS presses the index'th form's other buttons first (one that
// sets a cookie the request then carries), but none that clears or removes.
const scriptButtonsJS = `((i) => {
  const f = document.querySelectorAll('form')[i];
  if (!f || !f.querySelector('input[type=submit], button:not([type]), button[type=submit]')) return 0;
  const bs = Array.from(f.querySelectorAll('button[type=button], input[type=button]')).filter(b => !b.disabled &&
    !/cancel|close|back|reset|clear|delete|remove/i.test(b.textContent + ' ' + (b.value || '')));
  bs.slice(0, 3).forEach(b => b.click());
  return bs.length;
})`

// press loads each page in a tab of its own and presses its forms.
func press(ctx context.Context, env *engine.Env, pool *browser.Pool, pages <-chan scriptedPage, add func([]inject.Point)) {
	drain := func() {
		for range pages { //nolint:revive // the sender must not wait for a tab that didn't start
		}
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Log.Debug("no tab for scripted forms", "err", err)
		drain()
		return
	}
	defer tab.Close()
	site := registrable(env.Target.Hostname())
	tab.SetScope(func(host string) bool { return registrable(host) == site })
	hold := &atomic.Bool{}
	tap, err := tab.StartTap(func(o browser.Outbound) bool { return hold.Load() && sendsData(o) })
	if err != nil {
		drain()
		return
	}
	defer tap.Stop()
	for pg := range pages {
		if ctx.Err() != nil {
			continue
		}
		for _, i := range pg.forms {
			hold.Store(false)
			if err := tab.Navigate(ctx, pg.url.String()); err != nil {
				break
			}
			before, _, _ := tab.Cookies(pg.url)
			_ = tap.Drain()
			hold.Store(true)
			arg := "(" + strconv.Itoa(i) + ")"
			_, _ = browser.Evaluate[int](tab, scriptButtonsJS+arg)
			res, err := browser.Evaluate[string](tab, fillFormJS+arg)
			if err != nil || res != "pressed" {
				env.Log.Debug("scripted form not pressed", "page", pg.url.String(), "form", i, "result", res, "err", err)
				continue
			}
			typed, _ := browser.Evaluate[[]string](tab, typedJS+arg)
			var sent []browser.Outbound
			for wait := 0; wait < 10 && len(sent) == 0 && ctx.Err() == nil; wait++ {
				time.Sleep(50 * time.Millisecond)
				for _, o := range tap.Drain() {
					if o.Blocked && !o.WebSocket {
						sent = append(sent, o)
					}
				}
			}
			after, _, _ := tab.Cookies(pg.url)
			var pts []inject.Point
			for _, o := range sent {
				pts = append(pts, scriptedPoints(env, outboundRequest(o, pg.url.String()), typed, newCookies(before, after))...)
			}
			add(pts)
		}
	}
	hold.Store(false)
}

// sendsData reports whether a request is one a form sent, not a picture or
// a script the page loads meanwhile.
func sendsData(o browser.Outbound) bool {
	switch o.Type {
	case "XHR", "Fetch", "Document", "Ping", "Preflight":
		return true
	}
	return o.Method != "GET"
}

// newCookies are the cookies in after that before didn't have, or had with
// another value: the ones a script set.
func newCookies(before, after string) map[string]string {
	had := map[string]bool{}
	for _, c := range strings.Split(before, "; ") {
		had[c] = true
	}
	out := map[string]string{}
	for _, c := range strings.Split(after, "; ") {
		if k, v, ok := strings.Cut(c, "="); ok && !had[c] && !sessionLike.MatchString(k) {
			out[k] = v
		}
	}
	return out
}

// scriptedPoints are the points of a request a form's script made: its
// parameters, the headers and cookies the script set, and the parameters
// whose name the user typed.
func scriptedPoints(env *engine.Env, req browser.Request, typed []string, cookies map[string]string) []inject.Point {
	u, err := url.Parse(req.URL)
	if err != nil || !sameOrigin(env.Target, u) {
		return nil
	}
	source := "scripted-form@" + req.Page
	pts := inject.FromRequest(req.Method, u, req.ContentType, req.Body, req.Headers, source)
	base := inject.Request(req.Method, u, req.ContentType, req.Body, req.Headers, source)
	names := map[string]bool{}
	for _, v := range typed {
		names[v] = true
	}
	for _, p := range pts {
		if !names[p.Name] {
			continue
		}
		switch p.Location {
		case inject.LocQuery:
			p.Location = inject.LocQueryName
		case inject.LocForm:
			p.Location = inject.LocFormName
		default:
			continue
		}
		p.Value = p.Name
		pts = append(pts, p)
	}
	pts = append(pts, inject.ScriptHeaders(base, req.Headers)...)
	for _, k := range sortedKeys(cookies) {
		p := base
		p.Location, p.Name, p.Value = inject.LocCookie, k, cookies[k]
		pts = append(pts, p)
	}
	return pts
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
