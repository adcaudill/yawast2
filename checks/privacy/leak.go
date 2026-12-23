// Package privacy finds sensitive data a site's pages send to third
// parties: analytics, session replay, error reporting, advertising, and
// the like.
package privacy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	ruleCredential = "privacy.leak.credential" //nolint:gosec // a rule ID
	ruleSecret     = "privacy.leak.secret"
	ruleSensitive  = "privacy.leak.sensitive"
	rulePII        = "privacy.leak.pii"
)

// Budgets.
var (
	maxPages    = 20
	pageWorkers = 4                       // pages visited at once
	maxErrors   = 3                       // test errors raised, for error reporting tools
	afterTyping = 3 * time.Second         // for libraries that send in batches
	afterError  = 1500 * time.Millisecond // for error reporting
	afterLeave  = 1500 * time.Millisecond // for beacons sent as the page is left
	fieldTime   = 5 * time.Second
)

// Check loads pages in the headless browser with every request the page
// makes captured (beacons, pixels, WebSocket messages, and compressed
// bodies included), accepts the site's cookie banner if it shows one (what
// waits for consent loads only then), types made-up values into the page's fields by their
// meaning (an email address, a phone number, a name, a government ID, a
// card number, health information, a password), raises one test error,
// and leaves the page (which makes libraries send what they hold). Each
// request to another site, or to a known vendor's collection endpoint on
// any host (a vendor proxied through the site), is decoded (URL encoding,
// query strings, JSON, base64, gzip, zlib, deflate, lz-string) and
// searched for those values, as written, escaped, and SHA-256 hashed, and
// for the scan's own secrets: the account's password and session, tokens
// in the page's URL, and tokens in the browser's storage. A request
// carrying one of the scan's own secrets is answered in the browser and
// never leaves. Leaks are certain: only the page could have sent the
// value. Hashed identifiers (ad pixels' matching) are recorded as
// observations.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "privacy.leaks",
		Name: "Sensitive data sent to third parties",
		Description: "Loads pages in the headless browser, accepts the site's cookie banner (trackers that wait for consent " +
			"load only then), types made-up personal, financial, and health data into their fields, and finds it, or the scan's own password, session, and tokens, in what the page sends to analytics, " +
			"session replay, error reporting, advertising, and other third parties.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"privacy", "browser", "client-side"},
		Rules:         []string{ruleCredential, ruleSecret, ruleSensitive, rulePII},
		Observes:      []string{"privacy.consent", "privacy.destinations", "privacy.hashed-identifier"},
	}
}

// site is the target's registrable domain (or host, for addresses).
func site(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return host
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// destination is where a request went, when it went somewhere that
// matters: another site, or a known vendor's endpoint.
type destination struct {
	host    string
	vendor  vendor
	known   bool
	proxied bool
}

func (d destination) name() string {
	if d.known {
		return d.vendor.name
	}
	return d.host
}

func (d destination) category() string {
	if d.known {
		return d.vendor.category
	}
	return catOther
}

func destinationOf(raw, targetSite string) (destination, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return destination{}, false
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss":
	default:
		return destination{}, false
	}
	v, known, proxied := identify(u)
	if site(u.Hostname()) == targetSite && !known {
		return destination{}, false // the site's own
	}
	return destination{host: u.Hostname(), vendor: v, known: known, proxied: proxied && site(u.Hostname()) == targetSite}, true
}

// A hit is a value found in a request.
type hit struct {
	v     value
	f     form
	p     piece
	o     browser.Outbound
	d     destination
	page  string
	order int // the page's place in the visiting order
	found int // where in p.text
}

// values is the scan's set of values, shared with the browser's request
// path (the real ones decide what is held).
type values struct {
	mu  sync.Mutex
	all []value
}

func (vs *values) add(v ...value) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for _, x := range v {
		if len(x.forms) == 0 || slices.ContainsFunc(vs.all, func(y value) bool { return y.text == x.text }) {
			continue
		}
		vs.all = append(vs.all, x)
	}
}

func (vs *values) snapshot() []value {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	return slices.Clone(vs.all)
}

// carries reports whether a request carries one of the real values.
func carries(o browser.Outbound, real []value) bool {
	if len(real) == 0 {
		return false
	}
	for _, p := range pieces(o.URL, o.Headers, o.Body) {
		for _, v := range real {
			for _, f := range v.forms {
				if strings.Contains(p.text, f.s) {
					return true
				}
			}
		}
	}
	return false
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("finding data sent to third parties needs Chrome or Chromium (set --browser)")
		return nil
	}
	targetSite := site(env.Target.Hostname())
	known := &values{}
	known.add(scanSecrets(env)...)

	pages := choosePages(env)
	// Every page's URL tokens first: a token from one page that another
	// sends is held too.
	for _, page := range pages {
		if pu, err := url.Parse(page); err == nil {
			known.add(urlTokens(pu)...)
		}
	}
	var (
		mu     sync.Mutex
		hits   []hit
		dests  = map[string]map[string]bool{} // destination -> kinds of data it received
		raised atomic.Int32
		// agreed is set once a cookie banner was accepted: the browser
		// keeps the choice, so later pages show none to wait for.
		agreed  atomic.Bool
		banners = map[string]browser.Consent{} // page -> the banner it showed
		wg      sync.WaitGroup
		sem     = make(chan struct{}, pageWorkers)
	)
	// reserve takes one of the test errors, if any are left.
	reserve := func() bool {
		if raised.Add(1) <= int32(maxErrors) { //nolint:gosec // a small budget
			return true
		}
		raised.Add(-1)
		return false
	}
	for order, page := range pages {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			outs, planted := visit(ctx, env, pool, page, known, targetSite, reserve, &agreed)
			all := append(known.snapshot(), planted.values...)
			mu.Lock()
			defer mu.Unlock()
			if planted.consent.Shown {
				banners[page] = planted.consent
			}
			for _, o := range outs {
				d, ok := destinationOf(o.URL, targetSite)
				if !ok {
					continue
				}
				if dests[d.name()+" ("+d.category()+")"] == nil {
					dests[d.name()+" ("+d.category()+")"] = map[string]bool{}
				}
				for _, h := range find(o, all) {
					h.d, h.page, h.order = d, page, order
					hits = append(hits, h)
					dests[d.name()+" ("+d.category()+")"][h.v.kind.name] = true
				}
			}
		}()
	}
	wg.Wait()
	// In the order the pages were chosen, as visited one at a time.
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].order < hits[j].order })
	report(env, hits)
	reportConsent(env, pages, banners)
	if len(dests) > 0 {
		var items []string
		for d, kinds := range dests {
			k := slices.Sorted(func(yield func(string) bool) {
				for x := range kinds {
					if !yield(x) {
						return
					}
				}
			})
			if len(k) > 0 {
				items = append(items, d+": "+strings.Join(k, ", "))
			} else {
				items = append(items, d)
			}
		}
		sort.Strings(items)
		env.Observe(finding.Observation{Kind: "privacy.destinations", Subject: env.Target.String(), Value: fmt.Sprint(len(items)),
			Items: items})
	}
	return nil
}

// scanSecrets are the scan's own secrets: the account's password, and the
// session's cookies and tokens.
func scanSecrets(env *engine.Env) []value {
	var out []value
	pw := env.Settings.Auth.Primary().Password()
	if len(pw) >= 6 {
		out = append(out, newValue(kindPassword, "the account's password", pw, true))
	}
	if s := env.HTTP.Session(); s != nil {
		for _, sec := range s.Secrets {
			if len(sec) >= 12 && sec != pw {
				out = append(out, newValue(kindSession, "the signed-in session", sec, true))
			}
		}
	}
	for _, part := range strings.Split(env.HTTP.Cookie(), ";") {
		if name, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && len(v) >= 12 {
			out = append(out, newValue(kindSession, "cookie "+name+" (given with --cookie)", v, true))
		}
	}
	return out
}

// tracking recognizes pages that send data somewhere: a known vendor's
// script or snippet, or the browser APIs analytics use to send.
var tracking = regexp.MustCompile(`(?i)sendBeacon|keepalive|new Image\(\)\.src|gtag\(|fbq\(|_paq\.push|analytics\.(?:track|identify|page)\(|` +
	`posthog|Sentry|datadogRum|DD_RUM|mixpanel|amplitude|heap\.(?:track|identify)|rrweb|hotjar|_hjSettings|clarity|FS\.identify|` +
	`LogRocket|Bugsnag|Rollbar|newrelic|NREUM|intercomSettings|hs-scripts|googletagmanager|google-analytics|segment\.(?:com|io)|` +
	`fullstory|smartlook|mouseflow|_linkedin_partner_id|ttq\.|snaptr|pintrk|rdt\(`)

// choosePages are the pages visited, most likely to leak first: the
// target and the sign-in page, then pages by score: code that sends data
// to a third party (a vendor's script or snippet) first, a token in the
// URL, and fields asking for sensitive data.
func choosePages(env *engine.Env) []string {
	var out []string
	add := func(u string) {
		if u != "" && !slices.Contains(out, u) && len(out) < maxPages {
			out = append(out, u)
		}
	}
	add(env.Target.String())
	if s, ok := engine.Get(env.KB, facts.Session); ok && s.LoginURL != nil {
		add(s.LoginURL.String())
	}
	score := map[string]int{}
	var order []string
	note := func(u string, n int) {
		if _, ok := score[u]; !ok {
			order = append(order, u)
		}
		score[u] += n
	}
	targetSite := site(env.Target.Hostname())
	for _, ex := range facts.SortedPages(env.KB) {
		if !strings.Contains(ex.Response.Header.Get("Content-Type"), "html") {
			continue
		}
		u := ex.Request.URL.String()
		note(u, 0)
		if len(urlTokens(ex.Request.URL)) > 0 {
			note(u, 30)
		}
		body := string(ex.Body)
		if tracking.MatchString(body) || thirdPartyScript(body, ex.Request.URL, targetSite) {
			note(u, 50) // code that sends: what leaks needs it
		}
	}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Page == nil {
			continue
		}
		n := 0
		for _, fld := range f.Form.Fields {
			_, v, ok := plant(field{Type: fld.Type, Name: fld.Name, Tag: map[bool]string{true: "select"}[fld.Type == "select"]})
			if !ok {
				continue
			}
			switch v.kind.rule {
			case ruleCredential, ruleSensitive:
				n += 10
			case rulePII:
				n += 3
			default:
				n++
			}
		}
		note(f.Page.String(), min(n, 20))
	}
	sort.SliceStable(order, func(i, j int) bool { return score[order[i]] > score[order[j]] })
	for _, u := range order {
		add(u)
	}
	return out
}

var scriptSrc = regexp.MustCompile(`(?i)<script[^>]+src=["']?([^"'\s>]+)`)

// thirdPartyScript reports whether a page loads a script from another site.
func thirdPartyScript(body string, page *url.URL, targetSite string) bool {
	for _, m := range scriptSrc.FindAllStringSubmatch(body, -1) {
		if u, err := page.Parse(m[1]); err == nil && u.Host != "" && site(u.Hostname()) != targetSite {
			return true
		}
	}
	return false
}

// planted is what was done on a page.
type planted struct {
	values  []value
	raised  bool
	consent browser.Consent // the page's cookie banner
}

// fieldsJS marks the page's visible inputs and describes them.
const fieldsJS = `(() => {
  const out = [];
  let i = 0;
  for (const e of document.querySelectorAll('input, textarea')) {
    const st = getComputedStyle(e);
    if (e.disabled || e.readOnly || st.display === 'none' || st.visibility === 'hidden' || (e.offsetParent === null && st.position !== 'fixed')) continue;
    e.setAttribute('data-yawast-leak', String(i));
    let label = e.labels ? Array.from(e.labels).map(l => l.textContent).join(' ') : '';
    label += ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.getAttribute('placeholder') || '');
    out.push({i: i, tag: e.tagName.toLowerCase(), type: (e.getAttribute('type') || (e.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase(),
      name: e.name || '', id: e.id || '', autocomplete: e.getAttribute('autocomplete') || '', label: label.replace(/\s+/g, ' ').trim().slice(0, 200)});
    i++;
    if (out.length >= 40) break;
  }
  return JSON.stringify(out);
})()`

// storageJS lists the values in the page's storage.
const storageJS = `(() => {
  const out = [];
  for (const s of [window.localStorage, window.sessionStorage]) {
    try { for (let i = 0; i < s.length; i++) { const k = s.key(i); out.push([k, String(s.getItem(k))]); } } catch (e) {}
  }
  return JSON.stringify(out);
})()`

// reporterJS reports whether the page has an error reporting library.
const reporterJS = `!!(window.__SENTRY__ || window.Sentry || window.Bugsnag || window.Rollbar || window.rg4js || window.TrackJS ||
  window.newrelic || window.NREUM || window.DD_RUM || window.DD_LOGS || window.Honeybadger || window.airbrake || window.LogRocket ||
  window.Raygun || window.elasticApm || window.dtrum)`

// errorJS raises an error no handler catches, for error reporting tools.
const errorJS = `setTimeout(() => { throw new Error("yawast: a test error from a security scan (no action needed)"); }, 0); 1`

// visit loads a page with every request captured, accepts its cookie
// banner, types values into its fields, raises a test error, and leaves it.
func visit(ctx context.Context, env *engine.Env, pool *browser.Pool, page string, known *values, targetSite string, reserve func() bool, agreed *atomic.Bool) ([]browser.Outbound, planted) {
	var p planted
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		return nil, p
	}
	defer tab.Close()
	if err := tab.AsVisitor(); err != nil {
		env.Log.Debug("looking like a visitor", "err", err)
	}
	tap, err := tab.StartTap(func(o browser.Outbound) bool {
		if _, ok := destinationOf(o.URL, targetSite); !ok {
			return false
		}
		var real []value
		for _, v := range known.snapshot() {
			if v.real {
				real = append(real, v)
			}
		}
		return carries(o, real)
	})
	if err != nil {
		env.Log.Debug("capturing requests", "err", err)
		return nil, p
	}
	defer tap.Stop()
	wait := !agreed.Load()
	if err := tab.Navigate(ctx, page); err != nil {
		return tap.Drain(), p
	}
	// The browser's secrets first: what loads after the banner is accepted
	// is held from sending them too.
	known.add(browserSecrets(tab, env)...)
	if p.consent = tab.AcceptCookies(ctx, wait); p.consent.Accepted {
		agreed.Store(true)
		env.Log.Debug("cookie banner accepted", "page", page, "tool", p.consent.Tool, "button", p.consent.Button)
		tab.SettleBriefly(ctx)
		// Loaded again, as the visitor's next page is: many sites load
		// what they held back only then. (A page's fragment alone would
		// not load it again.)
		if strings.Contains(page, "#") {
			_ = tab.Navigate(ctx, "about:blank")
		}
		if err := tab.Navigate(ctx, page); err != nil {
			return tap.Drain(), p
		}
		known.add(browserSecrets(tab, env)...)
		tab.AcceptCookies(ctx, false) // a site that didn't keep the choice asks again
	}

	// Type into the fields.
	var fields []field
	if raw, err := browser.Evaluate[string](tab, fieldsJS); err == nil {
		_ = json.Unmarshal([]byte(raw), &fields)
	}
	for _, f := range fields {
		text, v, ok := plant(f)
		if !ok || ctx.Err() != nil {
			continue
		}
		fctx, cancel := context.WithTimeout(tab.Context(), fieldTime)
		_, err := chromedp.Run(fctx, chromedp.SendKeys(chromedp.CSS(fmt.Sprintf(`[data-yawast-leak="%d"]`, f.Index)), text+"\t"))
		cancel()
		if err == nil {
			p.values = append(p.values, v)
		}
	}
	if len(p.values) > 0 {
		sleep(ctx, afterTyping)
	}
	if has, _ := browser.Evaluate[bool](tab, reporterJS); has && reserve() {
		if _, err := browser.Evaluate[int](tab, errorJS); err == nil {
			p.raised = true
			sleep(ctx, afterError)
		}
	}
	// Leaving the page makes libraries send what they hold (pagehide,
	// visibilitychange, beacons).
	_ = tab.Navigate(ctx, "about:blank")
	sleep(ctx, afterLeave)
	return tap.Drain(), p
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// browserSecrets are the session's secrets the browser holds: HttpOnly
// session cookies, and tokens in storage.
func browserSecrets(tab *browser.Tab, env *engine.Env) []value {
	var out []value
	if cookies, err := chromedp.Call(tab.Context(), network.GetCookies, network.GetCookiesParams{URLs: []string{env.Target.String()}}); err == nil {
		for _, c := range cookies.Cookies {
			if c.HTTPOnly && len(c.Value) >= 12 && sessionNames.MatchString(c.Name) {
				out = append(out, newValue(kindSession, "cookie "+c.Name, c.Value, true))
			}
		}
	}
	var kv [][2]string
	if raw, err := browser.Evaluate[string](tab, storageJS); err == nil && json.Unmarshal([]byte(raw), &kv) == nil {
		for _, e := range kv {
			for _, s := range tokensIn(e[1]) {
				out = append(out, newValue(kindStorage, "storage "+e[0], s, true))
			}
		}
	}
	return out
}

// tokensIn finds JWTs in a stored value (alone, or in JSON).
func tokensIn(s string) []string {
	if jwtShape.MatchString(s) {
		return []string{s}
	}
	var out []string
	var doc any
	if json.Unmarshal([]byte(s), &doc) == nil {
		var walk func(any)
		walk = func(x any) {
			switch t := x.(type) {
			case map[string]any:
				for _, y := range t {
					walk(y)
				}
			case []any:
				for _, y := range t {
					walk(y)
				}
			case string:
				if jwtShape.MatchString(t) {
					out = append(out, t)
				}
			}
		}
		walk(doc)
	}
	return out
}

// find searches a request for the values.
func find(o browser.Outbound, vs []value) []hit {
	var out []hit
	ps := pieces(o.URL, o.Headers, o.Body)
	seen := map[string]bool{}
	for _, v := range vs {
		if seen[v.text] {
			continue
		}
		// The first form found, in the most decoded text that has it (which
		// names the field it travelled in).
		for _, f := range v.forms {
			best := -1
			at := 0
			for j, p := range ps {
				if i := strings.Index(p.text, f.s); i >= 0 && (best < 0 || len(p.how) > len(ps[best].how)) {
					best, at = j, i
				}
			}
			if best >= 0 {
				out = append(out, hit{v: v, f: f, p: ps[best], o: o, found: at})
				seen[v.text] = true
				break
			}
		}
	}
	return out
}
