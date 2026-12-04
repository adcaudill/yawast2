package dom

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Browser{}) }

const (
	ruleXSS      = "inject.xss.dom"
	ruleRedirect = "inject.redirect.dom"
)

// Budgets for the browser check.
var (
	maxBrowserPages = 25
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
  wrap(window, "eval", "eval");
  wrap(window, "setTimeout", "setTimeout");
  wrap(window, "setInterval", "setInterval");
  const F = window.Function;
  const hooked = function (...a) { report("Function", a[a.length - 1]); return F.apply(this, a); };
  hooked.prototype = F.prototype;
  window.Function = hooked;
})();`

// Browser loads crawled pages in headless Chrome with payloads in the URL
// fragment and query parameters, and observes what the page's own scripts
// do with them: a payload that executes (calls back into the check), a
// payload that reaches an HTML or script sink as markup, or a navigation to
// the marker host. It needs Chrome or Chromium, and is opt-in because it
// loads every page several times in a real browser.
type Browser struct{}

func (Browser) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.dom.browser",
		Name: "DOM-based XSS and open redirect (headless browser)",
		Description: "Loads pages in headless Chrome with payloads in the fragment and query, and confirms execution, " +
			"markup reaching a sink, or navigation to a marker host.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"injection", "xss", "javascript", "browser"},
		Rules:         []string{ruleXSS, ruleRedirect},
	}
}

// findBrowser returns the Chrome or Chromium executable: the configured
// one, or the first found in PATH or the usual install locations.
func findBrowser(configured string) string {
	if configured != "" {
		return configured
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	var paths []string
	switch runtime.GOOS {
	case "darwin":
		paths = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	case "windows":
		paths = []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// test is one page load with a payload.
type test struct {
	page    *url.URL // the page as crawled
	url     string   // what is loaded
	mark    string
	payload string
	param   string // "#" for the fragment, or the query parameter
	kind    string // "html", "script", or "url"
}

func payload(kind, mark, host string) string {
	switch kind {
	case "html":
		// No spaces or quotes, which browsers percent-encode in the fragment.
		return "<img/src/onerror=__yawastExec('" + mark + "')>"
	case "script":
		return "__yawastExec('" + mark + "')//"
	}
	return "https://" + host + "/" + mark
}

// tests returns the page loads for a page: each payload kind in the
// fragment, and the HTML payload in each query parameter.
func tests(page *url.URL, host string) []test {
	var out []test
	base := *page
	base.Fragment, base.RawFragment = "", ""
	for _, kind := range []string{"html", "script", "url"} {
		mark := markPrefix + strings.ToLower(inject.Letters(8))
		p := payload(kind, mark, host)
		out = append(out, test{page: page, url: base.String() + "#" + p, mark: mark, payload: p, param: "#", kind: kind})
	}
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
	exe := findBrowser(env.Settings.Browser)
	if exe == "" {
		env.Note("no Chrome or Chromium found (set --browser); the browser DOM check did not run")
		return nil
	}
	pages := browserPages(env)
	if len(pages) == 0 {
		return nil
	}
	host := markPrefix + strings.ToLower(inject.Letters(8)) + ".invalid"

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(exe),
		chromedp.IgnoreCertErrors,
		chromedp.NoSandbox, // CI containers run as root
		chromedp.DisableGPU,
		chromedp.Flag("user-agent", env.HTTP.UserAgent()),
	)
	if p := env.HTTP.Proxy(); p != nil {
		opts = append(opts, chromedp.Flag("proxy-server", p.String()))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	bctx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	obs := &observation{executed: map[string]bool{}, sinks: map[string][]sinkHit{}, navigated: map[string]string{}}
	dialogs := make(chan struct{}, 8)
	listenErr := chromedp.Listen(bctx, func(ev any) {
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
		case *page.EventJavascriptDialogOpening:
			select { // handled outside the listener, which must not run commands
			case dialogs <- struct{}{}:
			default:
			}
		}
	})
	if listenErr != nil {
		env.Note("the headless browser could not start (" + listenErr.Error() + "); the browser DOM check did not run")
		return nil
	}
	go func() {
		for {
			select {
			case <-bctx.Done():
				return
			case <-dialogs:
				_, _ = chromedp.Call(bctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false})
			}
		}
	}()

	headers := network.Headers{}
	for k, vs := range env.HTTP.Headers() {
		headers[k] = strings.Join(vs, ", ")
	}
	if c := env.HTTP.Cookie(); c != "" {
		headers["Cookie"] = c
	}
	err := func() error {
		if _, err := chromedp.Call(bctx, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		for _, name := range []string{"__yawastExec", "__yawastSink"} {
			if _, err := chromedp.Call(bctx, cdpruntime.AddBinding, cdpruntime.AddBindingParams{Name: name}); err != nil {
				return err
			}
		}
		if _, err := chromedp.Call(bctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: instrument}); err != nil {
			return err
		}
		if len(headers) > 0 {
			if _, err := chromedp.Call(bctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers}); err != nil {
				return err
			}
		}
		return nil
	}()
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); the browser DOM check did not run")
		return nil
	}

	for _, pg := range pages {
		// The best result per parameter (fragment or query name): an
		// execution beats a payload that only reached a sink.
		best := map[string]*finding.Finding{}
		var order []string
		for _, t := range tests(pg, host) {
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
			f := judge(obs, t)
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
		for _, param := range order {
			env.Emit(*best[param])
		}
	}
	return nil
}

var (
	htmlSinks = map[string]bool{"innerHTML": true, "outerHTML": true, "srcdoc": true, "document.write": true,
		"document.writeln": true, "insertAdjacentHTML": true, "createContextualFragment": true}
	codeSinks = map[string]bool{"eval": true, "Function": true, "setTimeout": true, "setInterval": true}
)

// browserPages returns the HTML pages to test, one per path and set of
// query parameter names.
func browserPages(env *engine.Env) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if !isHTML(ex) || !strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
			continue
		}
		u := ex.Request.URL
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
	// Leave the page, so its timers do not report during the next test.
	_ = chromedp.Do(ctx, chromedp.Navigate("about:blank"))
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// judge turns what the browser observed for t into a finding.
func judge(obs *observation, t test) *finding.Finding {
	obs.mu.Lock()
	defer obs.mu.Unlock()
	loc := finding.Location{URL: t.page.String(), Method: "GET", Parameter: t.param, ParameterIn: "query"}
	if t.param == "#" {
		loc.Parameter, loc.ParameterIn = "fragment", "fragment"
	}
	ev := finding.Evidence{Payload: t.payload, Data: map[string]string{"url": t.url}}
	hits := obs.sinks[t.mark]
	if len(hits) > 0 {
		ev.Data["sink"] = hits[0].Sink
		ev.Highlight = hits[0].Value
	}
	switch {
	case obs.executed[t.mark]:
		ev.Data["confirmed"] = "the payload executed"
		return &finding.Finding{RuleID: ruleXSS, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}
	case obs.navigated[t.mark] != "":
		ev.Data["navigated_to"] = obs.navigated[t.mark]
		ev.Highlight = obs.navigated[t.mark]
		return &finding.Finding{RuleID: ruleRedirect, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}
	}
	for _, h := range hits {
		// Markup or code that reached a sink intact, which did not run
		// (blocked by CSP, for example).
		intact := (t.kind == "html" && htmlSinks[h.Sink] && strings.Contains(h.Value, "<img/src/onerror=")) ||
			(t.kind == "script" && codeSinks[h.Sink] && strings.Contains(h.Value, "__yawastExec('"+t.mark+"')"))
		if intact {
			ev.Data["sink"], ev.Highlight = h.Sink, h.Value
			ev.Data["confirmed"] = "the payload reached the sink as markup or code but did not run"
			return &finding.Finding{RuleID: ruleXSS, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev}
		}
	}
	return nil
}
