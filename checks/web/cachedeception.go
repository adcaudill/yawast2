package web

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CacheDeception{}) }

const ruleCacheDeception = "http.cache-deception"

// Budgets for http.cache-deception.
var (
	maxWCDCandidates = 60 // pages tested for being personal
	maxWCDPages      = 10 // personal pages tested
	maxWCDDirs       = 3  // static directories tried
	maxWCDProbedDirs = 6  // static directories checked for a cache
)

// CacheDeception finds web cache deception: a cache in front of the site
// stores a visitor's own page (their account, their orders) under a URL
// an attacker chose, because the cache takes the URL for a static file
// while the application answers it with the page. The attacker sends the
// victim a link to such a URL, then requests it themselves and gets the
// victim's page from the cache.
//
// It starts from the site's personal pages: pages whose answer with the
// browser's cookies (the scan's session, or the cookies the site's pages
// set) has words, stable from one request to the next, that the answer
// without them doesn't. Each URL below is requested as the victim (with
// the cookies), and must be the personal page, so the application ignored
// what was added; then with no credentials at all, as the attacker. The
// personal words in that answer mean the cache stored the victim's page.
//
// The URLs are the discrepancies between caches and applications that
// PortSwigger's research describes, each with a random name in it, so the
// cache entry is the scan's own and no visitor's page is replaced:
//
//   - path mapping: /account/<random>.css, which an application with
//     REST-style or PATH_INFO routing answers with /account;
//   - delimiters: /account;<random>.css, and %00, %0a, %09, %23, %3f, and
//     others, where the application stops reading the path (Spring's
//     matrix variables, OpenLiteSpeed's %00, encoded # and ?);
//   - the application normalizing the path, the cache not:
//     /static/<random>/..%2f..%2faccount, which a cache rule for /static/
//     stores and nginx, IIS, or OpenLiteSpeed resolve to /account;
//   - the cache normalizing, the application not:
//     /account;%2f%2e%2e%2fstatic/<random>, which a cache resolves to
//     /static/<random> while the application stops at the delimiter;
//   - rules for one file (robots.txt, favicon.ico) and formats an
//     application serves its pages in (Rails' /account.ico): these have no
//     room for a random name in the path, so they are tried only when the
//     cache is shown to key on the query string, which then holds it.
type CacheDeception struct{}

func (CacheDeception) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cache-deception",
		Name: "Web cache deception",
		Description: "Requests the site's personal pages under URLs a cache takes for static files (/account/x.css, " +
			"/account;x.css, /static/x/..%2f..%2faccount, and others, each with a random name), with the browser's " +
			"cookies and then without, and reports personal pages a cache then serves to anyone.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"cache", "deployment"},
		Rules:         []string{ruleCacheDeception},
	}
}

// wcdExtensions are the extensions caches store by default, most common
// first.
var wcdExtensions = []string{"css", "js", "png", "ico", "svg", "woff2"}

// wcdDelimiters are characters, raw and encoded, that applications stop
// reading a path at, where caches read on.
var wcdDelimiters = []string{";", "%3b", "%00", "%0a", "%09", "%0d", "%23", "%3f", "!", "$", "&", "'", "(", ")", "*",
	"+", ",", "@", "|", "~", "%20", "%5c"}

// wcdDotDots are the ways "../" is written so that a cache doesn't resolve
// it and an application that decodes the path does.
var wcdDotDots = []string{"..%2f", "%2e%2e%2f", "..%5c"}

// wcdUsualDirs are static directories tried when the site's own aren't
// known.
var wcdUsualDirs = []string{"/static", "/assets"}

// wcdPersonalPath ranks pages likely to be personal first.
var wcdPersonalPath = regexp.MustCompile(`(?i)account|profile|setting|user|/me\b|/my|dashboard|member|order|cart|basket|billing|wallet|inbox|message|` +
	`balance|statement|invoice|summary|history|reward|subscription|preference`)

// wcdStatic recognizes paths of static files: not personal pages.
var wcdStatic = regexp.MustCompile(`(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|pdf|zip|mp4|webm|mp3|txt|xml)$`)

// wcdWord is a word of a page, for telling personal pages apart.
var wcdWord = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_@.\-]{5,}`)

// maxWCDMarkers bounds the personal words kept.
const maxWCDMarkers = 20

// wcdPage is a personal page: what only the visitor's answer says.
type wcdPage struct {
	u       *url.URL // the page, as crawled
	markers []string
}

// wcdRun is one scan's cache deception test.
type wcdRun struct {
	env     *engine.Env
	cookies string
	origin  string
	dirs    []string
	// queryKeyed is true when the cache was shown to key on the query
	// string: a fixed path is then safe to try with a random query.
	queryKeyed bool
}

func (CacheDeception) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	cookies, _ := wsCookies(env)
	if cookies == "" {
		return nil // nothing personal to cache
	}
	r := &wcdRun{env: env, cookies: cookies, origin: env.Target.Scheme + "://" + env.Target.Host}
	personal := r.personalPages(ctx)
	if len(personal) == 0 {
		return nil
	}
	r.dirs, r.queryKeyed = r.cacheRules(ctx)
	for _, p := range personal {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := r.test(ctx, p); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// get requests rawPath (sent as written) with cookie, and nothing else of
// the scan's credentials ("" for none).
func (r *wcdRun) get(ctx context.Context, rawPath, cookie string) *httpx.Exchange {
	u := &url.URL{Scheme: r.env.Target.Scheme, Host: r.env.Target.Host, Path: "/"}
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	p, q, _ := strings.Cut(rawPath, "?")
	req.URL.Opaque, req.URL.RawQuery = p, q
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	ex, err := r.env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// words returns the words of a response's body.
func words(ex *httpx.Exchange) map[string]bool {
	out := map[string]bool{}
	if ex == nil {
		return out
	}
	for _, w := range wcdWord.FindAllString(string(ex.Body), -1) {
		out[w] = true
	}
	return out
}

// personalPages returns the site's pages that are personal with the
// cookies, likely ones first.
func (r *wcdRun) personalPages(ctx context.Context) []wcdPage {
	var cands []*httpx.Exchange
	seen := map[string]bool{}
	for _, ex := range pages(r.env) {
		u := ex.Request.URL
		if !sameHost(r.env.Target, u) || ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK ||
			wcdStatic.MatchString(u.Path) || seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		cands = append(cands, ex)
	}
	// Pages named like personal ones first (/wallet/balance, /account),
	// then those under a section named so (/wallet/, a section's index),
	// then the rest; each tier a section at a time.
	tiers := make([][]*httpx.Exchange, 3)
	for _, ex := range cands {
		p := ex.Request.URL.Path
		switch {
		case wcdPersonalPath.MatchString(path.Base(p)) && !strings.HasSuffix(p, "/"):
			tiers[0] = append(tiers[0], ex)
		case wcdPersonalPath.MatchString(p):
			tiers[1] = append(tiers[1], ex)
		default:
			tiers[2] = append(tiers[2], ex)
		}
	}
	cands = slices.Concat(bySection(tiers[0]), bySection(tiers[1]), bySection(tiers[2]))
	var out []wcdPage
	for i, ex := range cands {
		if i == maxWCDCandidates || len(out) == maxWCDPages || ctx.Err() != nil {
			break
		}
		raw := ex.Request.URL.EscapedPath()
		if ex.Request.URL.RawQuery != "" {
			raw += "?" + ex.Request.URL.RawQuery
		}
		// One request each way first: most pages are the same for anyone.
		b1, n1 := r.get(ctx, raw, r.cookies), r.get(ctx, raw, "")
		if b1 == nil || n1 == nil || b1.Response.StatusCode != http.StatusOK {
			continue
		}
		w1, x1 := words(b1), words(n1)
		var markers []string
		for w := range w1 {
			if !x1[w] {
				markers = append(markers, w)
			}
		}
		if len(markers) > 0 {
			// Only what both answers with the cookies say, and neither
			// without: not a token minted per request.
			w2, x2 := words(r.get(ctx, raw, r.cookies)), words(r.get(ctx, raw, ""))
			markers = slices.DeleteFunc(markers, func(m string) bool { return !w2[m] || x2[m] })
		}
		if len(markers) == 0 {
			r.env.Log.Debug("cache deception: not personal", "page", raw)
			continue
		}
		r.env.Log.Debug("cache deception: personal page", "page", raw, "markers", len(markers))
		sort.Slice(markers, func(i, j int) bool {
			return len(markers[i]) > len(markers[j]) || (len(markers[i]) == len(markers[j]) && markers[i] < markers[j])
		})
		if len(markers) > maxWCDMarkers {
			markers = markers[:maxWCDMarkers]
		}
		out = append(out, wcdPage{u: ex.Request.URL, markers: markers})
	}
	return out
}

// bySection reorders pages to take one from each top-level section (the
// first segment of the path) in turn, keeping their order otherwise:
// sections are often routed, and cached, differently.
func bySection(exs []*httpx.Exchange) []*httpx.Exchange {
	var order []string
	groups := map[string][]*httpx.Exchange{}
	for _, ex := range exs {
		top := strings.SplitN(strings.TrimPrefix(ex.Request.URL.Path, "/"), "/", 2)[0]
		if top == "safe" { // a twin section: its own
			top = strings.Join(strings.SplitN(strings.TrimPrefix(ex.Request.URL.Path, "/"), "/", 3)[:min(2, strings.Count(ex.Request.URL.Path, "/"))], "/")
		}
		if _, ok := groups[top]; !ok {
			order = append(order, top)
		}
		groups[top] = append(groups[top], ex)
	}
	var out []*httpx.Exchange
	for len(out) < len(exs) {
		for _, k := range order {
			if g := groups[k]; len(g) > 0 {
				out = append(out, g[0])
				groups[k] = g[1:]
			}
		}
	}
	return out
}

// personal reports whether ex is the personal page: it has at least half
// of the page's personal words.
func (p wcdPage) personal(ex *httpx.Exchange) bool {
	if ex == nil || ex.Response.StatusCode != http.StatusOK {
		return false
	}
	w := words(ex)
	n := 0
	for _, m := range p.markers {
		if w[m] {
			n++
		}
	}
	return n > 0 && n*2 >= len(p.markers)
}

// cacheHit recognizes a response a cache served from storage.
func cacheHit(h http.Header) bool {
	for _, name := range []string{"X-Cache", "X-Cache-Status", "CF-Cache-Status", "X-Proxy-Cache", "X-Drupal-Cache", "X-Varnish-Cache", "Akamai-Cache-Status", "CDN-Cache"} {
		if strings.Contains(strings.ToUpper(h.Get(name)), "HIT") {
			return true
		}
	}
	if age, err := strconv.Atoi(strings.TrimSpace(h.Get("Age"))); err == nil && age > 0 {
		return true
	}
	// Varnish's X-Varnish holds two IDs on a hit.
	return len(strings.Fields(h.Get("X-Varnish"))) == 2
}

// cacheRules returns static directories to try (those of the site's
// files a cache is seen storing first, then the site's others, then the
// usual ones), and whether a cache was shown to key on the query string.
// One file of each directory is requested twice with a random query: a
// hit the second time is a cache storing that directory; a miss for the
// same file with another random query shows the query is in the key.
func (r *wcdRun) cacheRules(ctx context.Context) (dirs []string, queryKeyed bool) {
	fileOf := map[string]string{}
	var tops []string
	for _, ex := range pages(r.env) {
		if !isHTML(ex) {
			continue
		}
		for _, res := range htmlx.Resources(ex.Request.URL, ex.Body) {
			u := res.URL
			if !sameHost(r.env.Target, u) || !wcdStatic.MatchString(u.Path) {
				continue
			}
			d := path.Dir(u.Path)
			if d == "/" || d == "." {
				continue
			}
			// The first segment: cache rules name directories at the root.
			top := "/" + strings.SplitN(strings.TrimPrefix(d, "/"), "/", 2)[0]
			if _, ok := fileOf[top]; !ok {
				fileOf[top] = u.EscapedPath()
				tops = append(tops, top)
			}
		}
	}
	sort.Strings(tops)
	var hit, other []string
	for i, top := range tops {
		if ctx.Err() != nil {
			break
		}
		if i >= maxWCDProbedDirs {
			other = append(other, top)
			continue
		}
		f := fileOf[top]
		a := f + "?" + cacheBuster + "=" + inject.Token(10)
		first := r.get(ctx, a, "")
		second := r.get(ctx, a, "")
		if first == nil || second == nil || first.Response.StatusCode != http.StatusOK || !cacheHit(second.Response.Header) {
			other = append(other, top)
			continue
		}
		hit = append(hit, top)
		if len(hit) == 1 {
			again := r.get(ctx, f+"?"+cacheBuster+"="+inject.Token(10), "")
			queryKeyed = again != nil && !cacheHit(again.Response.Header)
		}
	}
	dirs = slices.Concat(hit, other)
	for _, d := range wcdUsualDirs {
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) > maxWCDDirs {
		dirs = dirs[:maxWCDDirs]
	}
	return dirs, queryKeyed
}

// wcdTry is a URL to try and the discrepancy it shows.
type wcdTry struct{ raw, technique string }

// test tries the discrepancies on p, and returns a finding for the first
// URL a cache stores the personal page under.
func (r *wcdRun) test(ctx context.Context, p wcdPage) *finding.Finding {
	pagePath := p.u.EscapedPath()
	query := p.u.RawQuery
	q := func(rawPath string) string {
		if query != "" {
			return rawPath + "?" + query
		}
		return rawPath
	}
	rnd := func() string { return "yw" + strings.ToLower(inject.Letters(8)) }
	// served reports whether the application answers rawPath with the
	// personal page.
	served := func(rawPath string) bool { return p.personal(r.get(ctx, q(rawPath), r.cookies)) }
	// segments is how many "../" climb from the page's path to the root.
	segments := strings.Count(strings.TrimSuffix(pagePath, "/"), "/")

	// Path mapping: does the application answer /account/<random>?
	var tries []wcdTry
	base := strings.TrimSuffix(pagePath, "/")
	if served(base + "/" + rnd()) {
		for _, ext := range wcdExtensions {
			tries = append(tries, wcdTry{base + "/" + rnd() + "." + ext, "path mapping: the application ignores what follows the page's path"})
		}
	}
	if f := r.tryAll(ctx, p, tries); f != nil {
		return f
	}
	// Delimiters the application stops at.
	var delims []string
	for _, d := range wcdDelimiters {
		if ctx.Err() != nil {
			return nil
		}
		if served(base + d + rnd()) {
			delims = append(delims, d)
		}
	}
	tries = nil
	for _, d := range delims {
		for _, ext := range wcdExtensions {
			tries = append(tries, wcdTry{base + d + rnd() + "." + ext, "delimiter: the application stops reading the path at \"" + d + "\""})
		}
	}
	if f := r.tryAll(ctx, p, tries); f != nil {
		return f
	}
	// The application normalizing the path, the cache not.
	tries = nil
	for _, dir := range r.dirs {
		ups := strings.Count(dir, "/") + 1
		for _, dd := range wcdDotDots {
			tries = append(tries, wcdTry{dir + "/" + rnd() + "/" + strings.Repeat(dd, ups) + strings.TrimPrefix(pagePath, "/"),
				"normalization: the application resolves an encoded \"../\" (" + dd + ") the cache leaves alone, under a cached directory (" + dir + "/)"})
		}
	}
	if f := r.tryAll(ctx, p, tries); f != nil {
		return f
	}
	// The cache normalizing the path, the application not: after a
	// delimiter the application stops at.
	tries = nil
	climb := strings.Repeat("%2f%2e%2e", segments) + "%2f"
	for _, d := range delims {
		for _, dir := range r.dirs {
			tries = append(tries, wcdTry{base + d + climb + strings.TrimPrefix(dir, "/") + "/" + rnd(),
				"normalization: the cache resolves an encoded \"/../\" to a cached directory (" + dir + "/), the application stops at \"" + d + "\""})
		}
	}
	if f := r.tryAll(ctx, p, tries); f != nil {
		return f
	}
	if !r.queryKeyed {
		return nil
	}
	// Fixed paths, made the scan's own by a random query string the cache
	// keys on.
	tries = nil
	bust := func(raw string) string { return raw + "?" + cacheBuster + "=" + inject.Token(10) }
	for _, d := range delims {
		for _, f := range []string{"robots.txt", "favicon.ico"} {
			tries = append(tries, wcdTry{bust(base + d + climb + f), "normalization: the cache resolves an encoded \"/../\" to /" + f +
				", which it always stores, the application stops at \"" + d + "\""})
		}
	}
	if query == "" {
		for _, ext := range wcdExtensions {
			tries = append(tries, wcdTry{bust(base + "." + ext), "format: the application serves the page for ." + ext})
		}
	}
	return r.tryAll(ctx, p, tries)
}

// tryAll tries each URL: as the victim, it must be the personal page; then
// as anyone, the personal page means the cache stored it.
func (r *wcdRun) tryAll(ctx context.Context, p wcdPage, tries []wcdTry) *finding.Finding {
	for _, t := range tries {
		if ctx.Err() != nil {
			return nil
		}
		victim := r.get(ctx, t.raw, r.cookies)
		if !p.personal(victim) {
			continue
		}
		attacker := r.get(ctx, t.raw, "")
		if !p.personal(attacker) && strings.Contains(strings.ToUpper(victim.Response.Header.Get("X-Cache")+victim.Response.Header.Get("X-Cache-Status")+
			victim.Response.Header.Get("CF-Cache-Status")), "MISS") {
			// Some caches store a URL the second time it's asked for.
			if victim = r.get(ctx, t.raw, r.cookies); p.personal(victim) {
				attacker = r.get(ctx, t.raw, "")
			}
		}
		if !p.personal(attacker) {
			continue
		}
		return r.finding(p, t, victim, attacker)
	}
	return nil
}

func (r *wcdRun) finding(p wcdPage, t wcdTry, victim, attacker *httpx.Exchange) *finding.Finding {
	full := r.origin + t.raw
	ev := attacker.Evidence()
	ev.Request.URL = full // as sent: the URL's own rendering of a raw path drops the host
	ev.Payload = t.raw
	shown := slices.Clone(p.markers)
	if len(shown) > 3 {
		shown = shown[:3]
	}
	ev.Highlight = shown[0]
	data := map[string]string{"url": full, "technique": t.technique,
		"shown": "the URL, requested with the visitor's cookies, is their page (" + p.u.Path + "); requested with no cookies, " +
			"it is the same page, from the cache",
		"personal": strings.Join(shown, ", ")}
	for _, h := range []string{"Age", "X-Cache", "X-Cache-Status", "CF-Cache-Status", "X-Varnish", "Cache-Control"} {
		if v := attacker.Response.Header.Get(h); v != "" {
			data[strings.ToLower(h)] = v
		}
	}
	ev.Data = data
	rel := victim.Exchange("The visitor (with their cookies) requesting the URL")
	rel.Request.URL = full
	ev.Related = []finding.Exchange{rel}
	return &finding.Finding{RuleID: ruleCacheDeception, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: p.u.String(), Method: http.MethodGet}, Evidence: ev}
}
