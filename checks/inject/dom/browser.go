package dom

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Browser{}) }

const (
	ruleXSS       = "inject.xss.dom"
	ruleRedirect  = "inject.redirect.dom"
	ruleCookie    = "inject.dom.cookie"
	ruleStorage   = "inject.dom.storage"
	ruleWebSocket = "inject.dom.websocket-url"
	ruleDomain    = "inject.dom.document-domain"
)

// Budgets for the browser check.
var (
	maxBrowserPages = 25
	pageWorkers     = 4                       // pages tested at once
	settleTime      = 1500 * time.Millisecond // for scripts that run after load
	loadTimeout     = 20 * time.Second
)

// markPrefix starts every marker; the instrumentation reports sink values
// containing it.
const markPrefix = "ywdom"

// instrument hooks the DOM's HTML, script, and attribute sinks before any
// page script runs, reporting values that contain a marker through the
// __yawastSink binding. Payloads that execute call __yawastExec.
const instrument = `(() => {
  const M = "` + markPrefix + `";
  const report = (sink, v) => {
    try { const s = String(v); if (s.indexOf(M) >= 0 && window.__yawastSink) window.__yawastSink(JSON.stringify({sink: sink, value: s.slice(0, 400)})); } catch (e) {}
  };
  const hookSetter = (proto, prop, name) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, Object.assign({}, d, { set(v) { report(name, v); return d.set.call(this, v); } }));
  };
  hookSetter(Element.prototype, "innerHTML", "innerHTML");
  hookSetter(Element.prototype, "outerHTML", "outerHTML");
  hookSetter(window.HTMLIFrameElement && HTMLIFrameElement.prototype, "srcdoc", "srcdoc");
  const wrap = (obj, fn, name, idx) => {
    const orig = obj && obj[fn];
    if (typeof orig !== "function") return;
    obj[fn] = function (...a) { report(typeof name === "function" ? name(a) : name, a[idx || 0]); return orig.apply(this, a); };
  };
  wrap(Document.prototype, "write", "document.write");
  wrap(Document.prototype, "writeln", "document.writeln");
  wrap(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
  wrap(Range.prototype, "createContextualFragment", "createContextualFragment");
  wrap(Element.prototype, "setAttribute", (a) => "setAttribute(" + String(a[0]).toLowerCase() + ")", 1);
  hookSetter(Document.prototype, "cookie", "document.cookie");
  hookSetter(Document.prototype, "domain", "document.domain");
  if (window.Storage) {
    const setItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (k, v) {
      report(this === window.sessionStorage ? "sessionStorage.setItem" : "localStorage.setItem", String(k) + "=" + String(v));
      return setItem.call(this, k, v);
    };
  }
  if (window.WebSocket) {
    const WS = window.WebSocket;
    const H = function (u, p) { report("WebSocket", u); return p === undefined ? new WS(u) : new WS(u, p); };
    H.prototype = WS.prototype;
    for (const k of ["CONNECTING", "OPEN", "CLOSING", "CLOSED"]) H[k] = WS[k];
    window.WebSocket = H;
  }
  wrap(window, "eval", "eval");
  wrap(window, "setTimeout", "setTimeout");
  wrap(window, "setInterval", "setInterval");
  const F = window.Function;
  const hooked = function (...a) { report("Function", a[a.length - 1]); return F.apply(this, a); };
  hooked.prototype = F.prototype;
  window.Function = hooked;
})();`

// Browser loads crawled pages in headless Chrome with payloads in the URL
// fragment and query parameters, and in web messages that claim to come
// from another origin, and observes what the page's own scripts do with
// them: a payload that executes (calls back into the check), a payload
// that reaches an HTML or script sink as markup, a navigation to the marker
// host, or a payload stored in a cookie, Web Storage, document.domain, or
// the host of a WebSocket's URL. It needs Chrome or Chromium, and is opt-in
// because it loads every page several times in a real browser.
type Browser struct{}

func (Browser) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.dom.browser",
		Name: "DOM-based XSS and open redirect (headless browser)",
		Description: "Loads pages in headless Chrome with payloads in the fragment, the query, and web messages, and " +
			"confirms execution, markup reaching a sink, navigation to a marker host, or payloads stored in cookies, Web " +
			"Storage, document.domain, or a WebSocket's host.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"injection", "xss", "javascript", "browser"},
		Rules:         []string{ruleXSS, ruleRedirect, ruleCookie, ruleStorage, ruleWebSocket, ruleDomain},
	}
}

// test is one page load with a payload.
type test struct {
	page    *url.URL // the page as crawled
	url     string   // what is loaded
	mark    string
	payload string
	param   string // "#" for the fragment, "message" for web messages, or the query parameter
	kind    string // "html", "script", "url", or "message" (all three, as messages)
	// messages are the message test's payloads, sent from origin.
	messages []string
	origin   string
	// subs are tests the same load also makes: a client-side route's query
	// parameters, each with its own payload (one load for them all).
	subs []test
}

func payload(kind, mark, host string) string {
	switch kind {
	case "html":
		// No spaces or quotes, which browsers percent-encode in the fragment.
		// It starts with the marker, so a URL built from it shows whether the
		// value chose the host. The end tags leave elements whose content
		// isn't markup, or where an <img> is dropped (a value written into
		// <select><option>: DVWA's DOM XSS); an end tag for an element that
		// isn't open is ignored.
		return mark + "</select></textarea></title></style></noscript><img/src/onerror=__yawastExec('" + mark + "')>"
	case "html-noslash":
		// For a value the app sends on in a URL's path (Juice Shop's
		// track-result id, to /rest/track-order/<id>), where a slash would
		// make another segment: spaces instead (a route's query, which the
		// app decodes).
		// No quotes either: the server may put it in a query of its own
		// (Juice Shop's $where), which a quote would break first. And short
		// (47 characters): Juice Shop cuts the id at 60.
		return "<img src=x onerror=__yawastExec(id) id=" + mark + ">"
	case "script":
		return "__yawastExec('" + mark + "')//"
	}
	return "https://" + host + "/" + mark
}

// tests returns the page loads for a page: each payload kind in the
// fragment, and the HTML payload in each query parameter.
func tests(page *url.URL, host string, routeParams map[string][]string) []test {
	// A client-side route in the fragment (#/search): its query parameters,
	// in the fragment, all in one load.
	if params, ok := routeParams[page.String()]; ok {
		if len(params) == 0 {
			return nil
		}
		path, _, _ := strings.Cut(page.Fragment, "?")
		var out []test
		for _, kind := range []string{"html", "html-noslash"} {
			var subs []test
			var q []string
			for _, name := range params {
				mark := markPrefix + strings.ToLower(inject.Letters(8))
				p := payload(kind, mark, host)
				q = append(q, url.QueryEscape(name)+"="+url.QueryEscape(p))
				subs = append(subs, test{page: page, mark: mark, payload: p, param: "#" + path + "?" + name, kind: "html"})
			}
			base := *page
			base.Fragment, base.RawFragment = "", ""
			u := base.String() + "#" + path + "?" + strings.Join(q, "&")
			for i := range subs {
				subs[i].url = u
			}
			first := subs[0]
			first.subs = subs[1:]
			out = append(out, first)
		}
		return out
	}
	var out []test
	base := *page
	base.Fragment, base.RawFragment = "", ""
	for _, kind := range []string{"html", "script", "url"} {
		mark := markPrefix + strings.ToLower(inject.Letters(8))
		p := payload(kind, mark, host)
		out = append(out, test{page: page, url: base.String() + "#" + p, mark: mark, payload: p, param: "#", kind: kind})
	}
	mark := markPrefix + strings.ToLower(inject.Letters(8))
	out = append(out, test{page: page, url: base.String(), mark: mark, param: "message", kind: "message",
		messages: []string{payload("html", mark, host), payload("script", mark, host), payload("url", mark, host)},
		origin:   "https://" + host})
	q := base.Query()
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		kinds := []string{"html"}
		if redirectLike(name) {
			kinds = append(kinds, "url")
		}
		for _, kind := range kinds {
			mark := markPrefix + strings.ToLower(inject.Letters(8))
			p := payload(kind, mark, host)
			u := base
			v := u.Query()
			v.Set(name, p)
			u.RawQuery = v.Encode()
			out = append(out, test{page: page, url: u.String(), mark: mark, payload: p, param: name, kind: kind})
		}
	}
	return out
}

// redirectLike reports parameter names that commonly hold a navigation
// target, which also get the URL payload.
func redirectLike(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"url", "uri", "next", "return", "redirect", "redir", "goto", "dest", "target", "continue", "callback"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return n == "to" || n == "r" || n == "u" || n == "go"
}

// observation is what the browser reported during one test.
type observation struct {
	mu        sync.Mutex
	executed  map[string]bool
	sinks     map[string][]sinkHit // by marker
	navigated map[string]string    // marker -> URL requested on the marker host
}

type sinkHit struct{ Sink, Value string }

func (Browser) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("no Chrome or Chromium found (set --browser); the browser DOM check did not run")
		return nil
	}
	pages := browserPages(env)
	// A single-page application's routes in the fragment, with the query
	// parameters its code reads: one load each.
	routeParams := map[string][]string{}
	for _, r := range engine.Slice(env.KB, facts.ClientRoutes) {
		if r.URL.Fragment != "" && len(r.Params) > 0 && routeParams[r.URL.String()] == nil {
			routeParams[r.URL.String()] = r.Params
			pages = append(pages, r.URL)
		}
	}
	if len(pages) == 0 {
		return nil
	}
	host := markPrefix + strings.ToLower(inject.Letters(8)) + ".invalid"

	obs := &observation{executed: map[string]bool{}, sinks: map[string][]sinkHit{}, navigated: map[string]string{}}
	// newTab opens a tab reporting to obs: markers are unique to each test,
	// so tabs can test pages at once.
	newTab := func() (*browser.Tab, error) {
		tab, err := pool.NewTab(ctx, func(ev any) {
			switch e := ev.(type) {
			case *cdpruntime.EventBindingCalled:
				obs.mu.Lock()
				defer obs.mu.Unlock()
				switch e.Name {
				case "__yawastExec":
					obs.executed[e.Payload] = true
				case "__yawastSink":
					var h sinkHit
					if json.Unmarshal([]byte(e.Payload), &h) == nil {
						for _, part := range strings.SplitAfter(h.Value, markPrefix)[1:] {
							mark := markPrefix + part[:min(8, len(part))]
							obs.sinks[mark] = append(obs.sinks[mark], h)
						}
					}
				}
			case *network.EventRequestWillBeSent:
				if u, err := url.Parse(e.Request.URL); err == nil && u.Hostname() == host {
					obs.mu.Lock()
					obs.navigated[strings.TrimPrefix(u.Path, "/")] = e.Request.URL
					obs.mu.Unlock()
				}
			}
		})
		if err != nil {
			return nil, err
		}
		for _, name := range []string{"__yawastExec", "__yawastSink"} {
			if _, err := chromedp.Call(tab.Context(), cdpruntime.AddBinding, cdpruntime.AddBindingParams{Name: name}); err != nil {
				tab.Close()
				return nil, err
			}
		}
		if _, err := chromedp.Call(tab.Context(), page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: instrument}); err != nil {
			tab.Close()
			return nil, err
		}
		return tab, nil
	}
	var tabs []*browser.Tab
	for range min(pageWorkers, len(pages)) {
		tab, err := newTab()
		if err != nil {
			if len(tabs) == 0 {
				env.Note("the headless browser could not start (" + err.Error() + "); the browser DOM check did not run")
				return nil
			}
			break
		}
		defer tab.Close()
		tabs = append(tabs, tab)
	}
	byURL := map[string]*httpx.Exchange{}
	for _, ex := range facts.SortedPages(env.KB) {
		byURL[ex.Request.URL.String()] = ex
	}
	var mu sync.Mutex // emitted, and the order findings are emitted in
	emitted := map[string]bool{}
	results := make([][]finding.Finding, len(pages))

	// testPage runs a page's tests on a tab, in order.
	testPage := func(bctx context.Context, i int) error {
		pg := pages[i]
		// The best result per parameter (fragment or query name): an
		// execution beats a payload that only reached a sink.
		best := map[string]*finding.Finding{}
		var order []string
		var out []finding.Finding
		for _, t := range tests(pg, host, routeParams) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if f := best[t.param]; f != nil && f.Confidence == finding.ConfidenceCertain {
				continue
			}
			if err := env.HTTP.Account(ctx); err != nil {
				return err
			}
			load(bctx, t)
			// A route the app sends elsewhere (Juice Shop's change-password,
			// signed out or not, to its search results) is that route's.
			landed := ""
			if len(t.subs) > 0 {
				if hash, err := chromedp.Run(bctx, chromedp.Evaluate[string](`location.hash`)); err == nil {
					landed, _, _ = strings.Cut(strings.TrimPrefix(hash, "#"), "?")
				}
			}
			for _, t := range append([]test{t}, t.subs...) {
				if landed != "" && strings.HasPrefix(t.param, "#/") {
					_, name, _ := strings.Cut(t.param, "?")
					t.param = "#" + landed + "?" + name
					pg := *t.page
					pg.Fragment, pg.RawFragment = landed, ""
					t.page = &pg
				}
				f, others := judge(obs, t)
				delivery := ""
				if t.kind == "message" {
					// Another site needs a window to send messages to.
					if delivery = messageDelivery(byURL[t.page.String()]); delivery == "" {
						continue
					}
					if f != nil {
						f.Evidence.Data["delivery"] = delivery
					}
				}
				mu.Lock()
				for _, o := range others {
					if k := o.RuleID + "|" + t.page.Path + "|" + t.param; !emitted[k] {
						emitted[k] = true
						if delivery != "" {
							o.Evidence.Data["delivery"] = delivery
						}
						out = append(out, o)
					}
				}
				mu.Unlock()
				if f == nil {
					continue
				}
				if prev, ok := best[t.param]; !ok {
					order = append(order, t.param)
					best[t.param] = f
				} else if prev.Confidence != finding.ConfidenceCertain && f.Confidence == finding.ConfidenceCertain {
					best[t.param] = f
				}
			}
		}
		for _, param := range order {
			out = append(out, *best[param])
		}
		results[i] = out
		return nil
	}

	// Pages to the tabs, each taking the next when it's done.
	next := make(chan int)
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	for _, tab := range tabs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if err := testPage(tab.Context(), i); err != nil {
					errOnce.Do(func() { firstErr = err })
				}
			}
		}()
	}
	for i := range pages {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	// Findings in the order of the pages, as when tested one at a time.
	// A route's query parameter that the app reads on every route (Juice
	// Shop shows its search results wherever q is): one finding, on the
	// shortest route, listing the others.
	type group struct {
		best   *finding.Finding
		routes []string
	}
	groups := map[string]*group{}
	var order []string
	for _, fs := range results {
		for i := range fs {
			f := &fs[i]
			p := f.Location.Parameter
			if !strings.HasPrefix(p, "#/") {
				env.Emit(*f)
				continue
			}
			route, name, _ := strings.Cut(p, "?")
			k := f.RuleID + "|" + name + "|" + f.Evidence.Data["sink"]
			g := groups[k]
			if g == nil {
				g = &group{}
				groups[k] = g
				order = append(order, k)
			}
			g.routes = append(g.routes, route)
			if g.best == nil || len(route) < len(strings.SplitN(g.best.Location.Parameter, "?", 2)[0]) {
				g.best = f
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		if len(g.routes) > 1 {
			sort.Strings(g.routes)
			g.best.Evidence.Data["routes"] = strings.Join(g.routes, ", ")
		}
		env.Emit(*g.best)
	}
	return firstErr
}

var (
	htmlSinks = map[string]bool{"innerHTML": true, "outerHTML": true, "srcdoc": true, "document.write": true,
		"document.writeln": true, "insertAdjacentHTML": true, "createContextualFragment": true}
	codeSinks = map[string]bool{"eval": true, "Function": true, "setTimeout": true, "setInterval": true}
)

// domSource matches script reading a DOM XSS source.
var domSource = regexp.MustCompile(`location\s*\.\s*(?:href|hash|search|pathname)|document\s*\.\s*(?:URL|documentURI|baseURI|referrer)|window\s*\.\s*name|addEventListener\(\s*["']message|onmessage|URLSearchParams`)

// browserPages returns the HTML pages to test, one per path and set of
// query parameter names: the crawled pages, and the queries of the GET
// forms and links found (a form's submission, which the crawl doesn't
// fetch, is where a script reading the query finds a value: DVWA's DOM XSS
// writes what follows default= in the URL).
func browserPages(env *engine.Env) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	var urls []*url.URL
	htmlPath := map[string]bool{}
	readsSource := map[string]bool{} // paths whose page's own script reads a DOM source
	for _, ex := range facts.SortedPages(env.KB) {
		if isHTML(ex) && strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
			urls = append(urls, ex.Request.URL)
			htmlPath[ex.Request.URL.Path] = true
			if domSource.Match(ex.Body) {
				readsSource[ex.Request.URL.Path] = true
			}
		}
	}
	for _, p := range facts.InjectionPoints(env) {
		// The query of a page known to be HTML.
		if p.Location == inject.LocQuery && p.Method == http.MethodGet && htmlPath[p.URL.Path] && p.URL.RawQuery != "" {
			urls = append(urls, p.URL)
		}
	}
	// Pages whose scripts read the URL, the referrer, the window's name,
	// or messages first, so the budget goes to them (DVWA's DOM XSS page
	// is one of 55).
	slices.SortStableFunc(urls, func(a, b *url.URL) int {
		switch ra, rb := readsSource[a.Path], readsSource[b.Path]; {
		case ra && !rb:
			return -1
		case rb && !ra:
			return 1
		}
		return 0
	})
	for _, u := range urls {
		names := make([]string, 0)
		for name := range u.Query() {
			names = append(names, name)
		}
		slices.Sort(names)
		k := u.Path + "?" + strings.Join(names, "&")
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, u)
		if len(out) == maxBrowserPages {
			env.Note("the browser DOM check tested the first " + strconv.Itoa(maxBrowserPages) + " pages")
			break
		}
	}
	return out
}

// load navigates to t.url and waits for scripts to run. Fragment tests
// also change the fragment after load, for pages that read it on hashchange.
func load(bctx context.Context, t test) {
	ctx, cancel := context.WithTimeout(bctx, loadTimeout)
	defer cancel()
	_ = chromedp.Do(ctx, chromedp.Navigate(t.url))
	_ = chromedp.Do(ctx, chromedp.Sleep(settleTime))
	if t.param == "#" {
		_, _ = chromedp.Run(ctx, chromedp.Evaluate[any](`location.hash = "x"; location.hash = `+jsString(t.payload)+`; 0`))
		_ = chromedp.Do(ctx, chromedp.Sleep(settleTime/2))
	}
	if t.kind == "message" {
		// Messages that claim another origin, so handlers that check the
		// sender reject them.
		var b strings.Builder
		for _, m := range t.messages {
			b.WriteString(`try { window.dispatchEvent(new MessageEvent("message", {data: ` + jsString(m) +
				`, origin: ` + jsString(t.origin) + `})); } catch (e) {}` + "\n")
		}
		b.WriteString("0")
		_, _ = chromedp.Run(ctx, chromedp.Evaluate[any](b.String()))
		_ = chromedp.Do(ctx, chromedp.Sleep(settleTime/2))
	}
	// Leave the page, so its timers do not report during the next test.
	_ = chromedp.Do(ctx, chromedp.Navigate("about:blank"))
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// judge turns what the browser observed for t into a finding.
// judge returns what one test showed: an XSS or redirect finding (the
// best one), and findings for payloads stored in other sinks.
func judge(obs *observation, t test) (*finding.Finding, []finding.Finding) {
	obs.mu.Lock()
	defer obs.mu.Unlock()
	loc := finding.Location{URL: t.page.String(), Method: "GET", Parameter: t.param, ParameterIn: "query"}
	switch t.param {
	case "#":
		loc.Parameter, loc.ParameterIn = "fragment", "fragment"
	case "message":
		loc.ParameterIn = "message"
	}
	newEv := func() finding.Evidence {
		ev := finding.Evidence{Payload: t.payload, Data: map[string]string{"url": t.url}}
		if t.kind == "message" {
			ev.Payload = strings.Join(t.messages, "  |  ")
			ev.Data["message_origin"] = t.origin
		}
		return ev
	}
	hits := obs.sinks[t.mark]

	var others []finding.Finding
	reported := map[string]bool{}
	for _, h := range hits {
		rule := ""
		switch h.Sink {
		case "document.cookie":
			rule = ruleCookie
		case "localStorage.setItem", "sessionStorage.setItem":
			rule = ruleStorage
		case "document.domain":
			rule = ruleDomain
		case "WebSocket":
			if hostHasMark(h.Value, t.mark) {
				rule = ruleWebSocket
			}
		}
		if rule == "" || reported[rule] {
			continue
		}
		reported[rule] = true
		ev := newEv()
		ev.Data["sink"], ev.Highlight = h.Sink, h.Value
		others = append(others, finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev})
	}

	ev := newEv()
	if len(hits) > 0 {
		ev.Data["sink"] = hits[0].Sink
		ev.Highlight = hits[0].Value
	}
	switch {
	case obs.executed[t.mark]:
		ev.Data["confirmed"] = "the payload executed"
		return &finding.Finding{RuleID: ruleXSS, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}, others
	case obs.navigated[t.mark] != "":
		ev.Data["navigated_to"] = obs.navigated[t.mark]
		ev.Highlight = obs.navigated[t.mark]
		return &finding.Finding{RuleID: ruleRedirect, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}, others
	}
	for _, h := range hits {
		// Markup or code that reached a sink intact, which did not run
		// (blocked by CSP, for example).
		html := t.kind == "html" || t.kind == "message"
		script := t.kind == "script" || t.kind == "message"
		intact := (html && htmlSinks[h.Sink] && strings.Contains(h.Value, "<img/src/onerror=")) ||
			(script && codeSinks[h.Sink] && strings.Contains(h.Value, "__yawastExec('"+t.mark+"')"))
		if intact {
			ev.Data["sink"], ev.Highlight = h.Sink, h.Value
			ev.Data["confirmed"] = "the payload reached the sink as markup or code but did not run"
			return &finding.Finding{RuleID: ruleXSS, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev}, others
		}
	}
	return nil, others
}

// hostHasMark reports whether a URL's host starts with the marker: the
// value chose where it connects.
func hostHasMark(u, mark string) bool {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		rest = strings.TrimPrefix(u, "//")
	}
	return strings.HasPrefix(rest, mark)
}

// messageDelivery returns how another site could send the page messages:
// in an iframe (the page may be framed), or a window it opens (COOP doesn't
// sever it); "" when neither.
func messageDelivery(ex *httpx.Exchange) string {
	if ex == nil {
		return "iframe"
	}
	h := ex.Response.Header
	framed := h.Get("X-Frame-Options") == ""
	for _, csp := range h.Values("Content-Security-Policy") {
		if strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			framed = false
		}
	}
	if framed {
		return "iframe"
	}
	coop := strings.ToLower(strings.TrimSpace(strings.Split(h.Get("Cross-Origin-Opener-Policy"), ";")[0]))
	if coop == "same-origin" || coop == "noopener-allow-popups" {
		return ""
	}
	return "window.open"
}
