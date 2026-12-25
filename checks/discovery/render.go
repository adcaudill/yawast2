package discovery

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/jsonrpc"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Render{}) }

// Budgets for rendering.
var (
	maxRenderPages = 150
	// maxRouteScripts bounds the scripts read for a router's table.
	maxRouteScripts = 12
	maxRenderDepth  = 3
	maxAPIItems     = 200
)

// resetPath marks password-reset and recovery screens.
var resetPath = regexp.MustCompile(`(?i)reset|forgot|recover|lost|password`)

// maxCaptures bounds the scripted credential screens submitted.
const maxCaptures = 3

// Render loads client-rendered pages (application shells whose HTML holds
// little but scripts) in a headless browser, so their links, forms, and
// query parameters reach the checks that test them, as the HTML crawl's do.
// It follows the rendered pages' same-origin links (client-side routes),
// and records the requests the pages' scripts make (XHR, fetch). With
// --render auto (the default) it renders only pages that need it, when a
// browser is available; when none is, the report says which checks had
// little to test.
type Render struct{}

func (Render) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.render",
		Name: "Client-rendered pages",
		Description: "Detects JavaScript application shells and renders them in headless Chrome to find their links, " +
			"forms, parameters, and API requests (--render).",
		Phase:         engine.PhaseAnalysis, // after the HTML crawl; before the active checks that use what it finds
		Leads:         true,                 // and before the analysis checks that read its pages, forms, and requests
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Fills in and submits each rendered form, with every request but GETs held in the browser, to read the requests the page's script would send (they become injection points without being sent)."}},
		Tags:          []string{"discovery", "browser"},
		Observes:      []string{"crawl.render", "api.requests"},
	}
}

func (Render) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	mode := env.Settings.Render
	if mode == "" {
		mode = "auto"
	}

	var htmlPages []*httpx.Exchange
	shellPages := map[string]bool{}
	var start []*url.URL
	var signals []string
	for _, ex := range facts.SortedPages(env.KB) {
		if !isHTML(ex) || ex.Response.StatusCode >= 300 || !sameOrigin(env.Target, ex.Request.URL) {
			continue
		}
		htmlPages = append(htmlPages, ex)
		if s := htmlx.ClientRendered(ex.Body); s.Needed {
			shellPages[normalize(ex.Request.URL)] = true
			start = append(start, ex.Request.URL)
			if len(signals) == 0 {
				signals = s.Signals
			}
		}
	}
	if mode == "always" {
		start = nil
		for _, ex := range htmlPages {
			start = append(start, ex.Request.URL)
		}
	}
	if len(start) == 0 {
		return nil
	}

	coverage := "links, forms, and parameters exist only after the scripts run, so the checks that test them " +
		"(injection, open redirect, user enumeration, backups) had little to test"
	if len(shellPages) > 0 {
		env.Observe(finding.Observation{Kind: "crawl.render", Subject: start[0].String(), Value: "client-rendered",
			Items: signals, Data: map[string]string{"shell_pages": strconv.Itoa(len(shellPages))}})
	}
	if mode == "never" {
		env.Note("the site renders in the browser (" + strings.Join(signals, "; ") + "): its " + coverage +
			"; rendering is off (--render never)")
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("the site renders in the browser (" + strings.Join(signals, "; ") + "): its " + coverage +
			"; install Chrome or Chromium, or set --browser, to render it")
		return nil
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); client-rendered pages were not rendered")
		return nil
	}
	defer tab.Close()
	site := registrable(env.Target.Hostname())
	tab.SetScope(func(host string) bool { return registrable(host) == site })

	r := &renderRun{env: env, tab: tab, points: newPointSet(env), linked: map[string]bool{}, visited: map[string]bool{}, routesDone: map[string]bool{},
		knownForms: map[string]bool{}, shellPages: shellPages, crawled: map[string]bool{}, capturedPages: map[string]bool{},
		shellBody: map[string][]byte{}, submitted: map[string]bool{}}
	if env.Allows(engine.Intrusive) {
		hold := &atomic.Bool{}
		if tap, err := tab.StartTap(func(o browser.Outbound) bool {
			return hold.Load() && o.Method != "GET" && o.Method != "HEAD" && o.Method != "OPTIONS"
		}); err == nil {
			r.tap, r.hold = tap, hold
			defer tap.Stop()
		}
	}
	for _, ex := range htmlPages {
		if shellPages[normalize(ex.Request.URL)] {
			r.shellBody[normalize(ex.Request.URL)] = ex.Body
		}
	}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		r.knownForms[formKey(f.Form)] = true
	}
	for _, ex := range htmlPages {
		r.crawled[normalize(ex.Request.URL)] = true
	}
	queue := make([]renderItem, 0, len(start))
	for _, u := range start {
		r.visited[normalize(u)] = true
		queue = append(queue, renderItem{u: u})
	}
	rendered := 0
	for len(queue) > 0 && rendered < maxRenderPages {
		if err := ctx.Err(); err != nil {
			return err
		}
		it := queue[0]
		queue = queue[1:]
		next, ok := r.render(ctx, it)
		if !ok {
			continue
		}
		rendered++
		queue = append(queue, next...)
	}
	if len(queue) > 0 {
		env.Note("rendering stopped at " + strconv.Itoa(maxRenderPages) + " pages; " + strconv.Itoa(len(queue)) +
			" more client-side pages were found but not rendered")
	}
	r.save(rendered)
	return nil
}

type renderItem struct {
	u     *url.URL
	depth int
}

type renderRun struct {
	env        *engine.Env
	tab        *browser.Tab
	points     *pointSet
	forms      []facts.Form
	knownForms map[string]bool
	linked     map[string]bool
	loaded     []string // files the pages loaded (facts.LoadedFiles)
	visited    map[string]bool
	shellPages map[string]bool // crawled pages that are shells
	crawled    map[string]bool // every crawled HTML page
	// The apps' own routes: found once per app (a site can have two: a
	// blog's theme and its admin, Ghost's /ghost/), from the first shell's
	// scripts and the links it draws. An app is the scripts its shell
	// loads (appKey).
	routesDone map[string]bool
	routes     []facts.ClientRoute
	shellBody  map[string][]byte // crawled shells' HTML, by normalized URL
	// Forms submitted with their requests held (intrusive): see submit.go.
	tap           *browser.Tap
	hold          *atomic.Bool
	submitted     map[string]bool
	heldForms     int
	requests      []browser.Request
	seenReq       map[string]bool
	captured      []facts.CapturedLogin
	capturedPages map[string]bool
	uncaptured    []string // scripted credential screens whose request was not found
}

// render loads one page and collects what it shows; it returns the
// client-side pages to render next.
func (r *renderRun) render(ctx context.Context, it renderItem) ([]renderItem, bool) {
	env := r.env
	if it.u.Fragment != "" {
		// A route in the fragment: from a blank page, so the app starts
		// on it (a change of fragment alone fires no load).
		_ = r.tab.Navigate(ctx, "about:blank")
	}
	if err := r.tab.Navigate(ctx, it.u.String()); err != nil && ctx.Err() != nil {
		return nil, false
	}
	html, loc, err := r.tab.Snapshot()
	if err != nil {
		env.Log.Debug("render failed", "url", it.u, "err", err)
		return nil, false
	}
	base, err := url.Parse(loc)
	if err != nil {
		base = it.u
	} else if !sameOrigin(env.Target, base) {
		// It went to another site (a redirect link): its links are that
		// site's, not this one's.
		return nil, false
	}
	r.collectRequests()

	links, forms := htmlx.ParseLinks(base, []byte(html))
	for _, f := range forms {
		if !sameOrigin(env.Target, f.Action) {
			continue
		}
		r.linked[f.Action.Path] = true
		r.points.add(inject.FromForm(f, "rendered-form@"+base.String())...)
		if k := formKey(f); !r.knownForms[k] {
			r.knownForms[k] = true
			r.forms = append(r.forms, facts.Form{Page: base, Form: f, Rendered: true})
		}
	}
	var next []renderItem
	for _, l := range links {
		u := l.URL
		if !facts.UnderTarget(env, u) || staticExt.MatchString(u.Path) || !r.points.follow(l) {
			continue
		}
		r.linked[u.Path] = true
		r.points.add(inject.FromURL(u, "rendered-link@"+base.String())...)
		k := normalize(u)
		// Pages the HTML crawl already read as server-rendered need no
		// rendering; client-side routes (and shells) do.
		if r.visited[k] || it.depth+1 > maxRenderDepth || (r.crawled[k] && !r.shellPages[k]) {
			continue
		}
		r.visited[k] = true
		next = append(next, renderItem{u: u, depth: it.depth + 1})
	}
	if k := normalize(it.u); r.shellPages[k] {
		if app := appKey(it.u, r.shellBody[k]); !r.routesDone[app] {
			r.routesDone[app] = true
			next = append(next, r.findRoutes(ctx, it, html, loc)...)
		}
	}
	if r.tap != nil {
		if held := r.submitForms(ctx, r.tap, r.hold, base, html); len(held) > 0 {
			env.Log.Debug("forms submitted, held", "page", base.String(), "requests", heldRequests(held))
			r.requests = append(r.requests, held...)
		}
	}
	// Last, as it changes the page: a credential screen without an HTML
	// form is submitted once, to capture the request its script sends.
	if f, err := r.tab.FindLogin(); err == nil && f.Scripted && (f.Password || resetPath.MatchString(base.Path)) {
		r.capture(ctx, base, f)
	}
	return next, true
}

// capture submits a scripted credential screen with a username that cannot
// exist and a random password, and records the request carrying them.
func (r *renderRun) capture(ctx context.Context, page *url.URL, f browser.LoginFields) {
	// A client-side route's screen is its own (#/login and #/register share
	// the path /).
	key := page.Path + "#" + page.Fragment
	if len(r.captured) >= maxCaptures || r.capturedPages[key] {
		return
	}
	r.capturedPages[key] = true
	user := "yw" + strings.ToLower(inject.Letters(10))
	if f.Email {
		user += "@example.com"
	}
	password := "Yw!" + inject.Token(14)
	attempt, err := r.tab.SubmitLogin(ctx, user, password)
	if err != nil {
		r.uncaptured = append(r.uncaptured, page.String())
		return
	}
	for _, req := range attempt.Requests {
		if u, err := url.Parse(req.URL); err == nil && f.Password {
			if p := facts.PasswordParam(u, password); p != "" {
				engine.Append(r.env.KB, facts.PasswordURLs, facts.PasswordURL{Page: page, URL: u, Param: p, Request: true, Method: req.Method})
			}
		}
	}
	r.requests = append(r.requests, attempt.Requests...) // the sign-in API is also an injection point
	for _, req := range attempt.Requests {
		u, err := url.Parse(req.URL)
		if err != nil || !sameOrigin(r.env.Target, u) {
			continue
		}
		for _, p := range inject.FromRequest(req.Method, u, req.ContentType, req.Body, req.Headers, "login@"+page.String()) {
			if p.Value == user {
				r.captured = append(r.captured, facts.CapturedLogin{Page: page, Point: p, Password: f.Password, Status: req.Status})
				return
			}
		}
	}
	r.uncaptured = append(r.uncaptured, page.String())
}

func (r *renderRun) collectRequests() {
	if r.seenReq == nil {
		r.seenReq = map[string]bool{}
	}
	r.loaded = append(r.loaded, r.tab.Loaded()...)
	for _, req := range r.tab.Requests() {
		u, err := url.Parse(req.URL)
		if err != nil {
			continue
		}
		k := req.Method + " " + u.Scheme + "://" + u.Host + u.Path + " " + req.ContentType + " " + strings.Join(paramNames(u), ",")
		if r.seenReq[k] {
			continue
		}
		r.seenReq[k] = true
		if c, _, err := r.tab.Cookies(u); err == nil {
			req.Cookie = c
		}
		r.requests = append(r.requests, req)
	}
}

// apiPoints turns the captured same-origin requests into injection points;
// it returns the other hosts of the site the scripts called, which are not
// tested (they are other targets).
func (r *renderRun) apiPoints() (n int, otherHosts []string) {
	seen, headers := map[string]bool{}, map[string]bool{}
	before := len(r.points.list)
	for _, req := range r.requests {
		u, err := url.Parse(req.URL)
		if err != nil || req.Method == browser.MethodWebSocket { // WebSockets are http.websocket's
			continue
		}
		if !sameOrigin(r.env.Target, u) {
			if h := u.Host; !seen[h] {
				seen[h] = true
				otherHosts = append(otherHosts, h)
			}
			continue
		}
		pts := inject.FromRequest(req.Method, u, req.ContentType, req.Body, req.Headers, "api@"+req.Page)
		// A header the scripts add (a tenant, a locale) goes with every
		// request: tested on the first that has it.
		for _, p := range inject.ScriptHeaders(inject.Request(req.Method, u, req.ContentType, req.Body, req.Headers, "api@"+req.Page), req.Headers) {
			if k := strings.ToLower(p.Name); !headers[k] {
				headers[k] = true
				pts = append(pts, p)
			}
		}
		// A JSON-RPC call: what it may do is in its method's name, not its
		// HTTP method (always POST).
		if m, ok := jsonrpc.FromBody(req.Body); ok {
			safety := jsonrpc.Classify(m.Name)
			if safety == jsonrpc.Destructive && !r.env.Settings.Destructive {
				continue
			}
			for i := range pts {
				pts[i].ReadOnly = safety == jsonrpc.ReadOnly
				if safety != jsonrpc.ReadOnly {
					pts[i].Operation = "method " + m.Name
				}
				pts[i].Context = append(pts[i].Context, m.Name)
				if jp := pts[i].JSONPath; len(jp) >= 2 && jp[0] == "params" {
					pts[i].Name = m.Name + strings.TrimPrefix(pts[i].Name, "params")
				}
			}
		}
		r.points.add(pts...)
	}
	sort.Strings(otherHosts)
	return len(r.points.list) - before, otherHosts
}

func (r *renderRun) save(rendered int) {
	env := r.env
	apiPoints, otherHosts := r.apiPoints()
	if len(otherHosts) > 0 {
		env.Note("the site's scripts call other hosts (" + strings.Join(otherHosts, ", ") +
			"); their requests were not tested: scan them as targets of their own")
	}
	paths := make([]string, 0, len(r.linked))
	for p := range r.linked {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	engine.Append(env.KB, facts.LinkedPaths, paths...)
	engine.Append(env.KB, facts.Forms, r.forms...)
	engine.Append(env.KB, facts.Points, r.points.list...)
	r.points.held.Note(env, "were not followed or tested")
	engine.Append(env.KB, facts.APIRequests, r.requests...)
	engine.Append(env.KB, facts.LoadedFiles, r.loaded...)
	engine.Append(env.KB, facts.CapturedLogins, r.captured...)
	engine.Append(env.KB, facts.ClientRoutes, r.routes...)

	data := map[string]string{"rendered": strconv.Itoa(rendered), "forms": strconv.Itoa(len(r.forms)),
		"points": strconv.Itoa(len(r.points.list)), "api_requests": strconv.Itoa(len(r.requests)),
		"api_points": strconv.Itoa(apiPoints)}
	if len(r.captured) > 0 {
		var pages []string
		for _, c := range r.captured {
			pages = append(pages, c.Page.String())
		}
		data["captured_logins"] = strings.Join(pages, " ")
	}
	env.Observe(finding.Observation{Kind: "crawl.render", Subject: env.Target.String(), Value: "rendered " + strconv.Itoa(rendered) + " pages",
		Data: data})
	if len(r.requests) > 0 {
		var items []string
		for _, req := range r.requests {
			item := req.Method + " " + describeURL(req.URL)
			if req.ContentType != "" {
				item += " (" + req.ContentType + ")"
			}
			items = append(items, item)
			if len(items) == maxAPIItems {
				break
			}
		}
		env.Observe(finding.Observation{Kind: "api.requests", Subject: env.Target.String(), Value: strconv.Itoa(len(r.requests)) + " requests",
			Items: items})
	}
	if len(r.uncaptured) > 0 {
		env.Note("credential screens without an HTML form on " + strings.Join(r.uncaptured, ", ") +
			": submitting them sent no request carrying the username, so user enumeration could not test them")
	}
	env.Log.Debug("render complete", "pages", rendered, "forms", len(r.forms), "points", len(r.points.list), "requests", len(r.requests))
}

// registrable returns host's registrable domain (example.co.uk for
// api.example.co.uk), or host itself for IP addresses and unknown suffixes.
func registrable(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

func paramNames(u *url.URL) []string {
	var names []string
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// describeURL is a URL without its query values (which can hold tokens and
// change on every request), listing the parameter names instead.
func describeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	names := paramNames(u)
	u.RawQuery, u.Fragment = "", ""
	if len(names) == 0 {
		return u.String()
	}
	return u.String() + " ?" + strings.Join(names, "&")
}

// findRoutes reads the app's routes once, from the shell's scripts (its
// router's table) and the hash routes the rendered page links to, and
// returns them to render: as #/route where the app routes by the fragment,
// else /route. The query parameters the code reads go with them, for the
// DOM checks.
func (r *renderRun) findRoutes(ctx context.Context, it renderItem, html, loc string) []renderItem {
	var scripts [][]byte
	body := r.shellBody[normalize(it.u)]
	for _, src := range shellScripts(it.u, body) {
		if len(scripts) >= maxRouteScripts || ctx.Err() != nil {
			break
		}
		if !sameOrigin(r.env.Target, src) {
			continue
		}
		if ex, err := r.env.HTTP.Get(ctx, src.String()); err == nil && ex.Response.StatusCode == 200 {
			scripts = append(scripts, ex.Body)
		}
	}
	dom := domRoutes(html)
	hash := htmlx.HashRoute(loc) || len(dom) > 0 // the app routes by the fragment
	// The router table's routes (no leading slash), then the fragments the
	// page links to, as written.
	type route struct{ name, fragment string }
	var routes []route
	for _, t := range routeTable(scripts) {
		routes = append(routes, route{t, "/" + t})
	}
	for _, d := range dom {
		routes = append(routes, route{strings.TrimLeft(d, "!/"), d})
	}
	pairs, names := clientParams(scripts)
	r.fetchScriptPaths(ctx, it.u, scriptPaths(scripts))
	var next []renderItem
	seen := map[string]bool{}
	for _, rt := range routes {
		if seen[rt.name] {
			continue
		}
		seen[rt.name] = true
		u := *it.u
		u.RawQuery = ""
		if hash {
			u.Fragment = rt.fragment
		} else {
			u.Path, u.Fragment = "/"+rt.name, ""
		}
		params := pairs[rt.name]
		if len(params) == 0 {
			params = names
		}
		cr := facts.ClientRoute{URL: &u, Params: params}
		r.routes = append(r.routes, cr)
		k := normalize(&u) + "#" + u.Fragment
		if r.visited[k] {
			continue
		}
		r.visited[k] = true
		next = append(next, renderItem{u: &u, depth: it.depth + 1})
	}
	if len(routes) > 0 {
		r.env.Log.Debug("client routes", "app", it.u.Path, "count", len(seen), "hash", hash, "params", strings.Join(names, ","))
	}
	return next
}

// appKey names the app a shell is: the paths of the scripts it loads (a
// theme's pages share theirs; an admin app has its own).
func appKey(page *url.URL, body []byte) string {
	var paths []string
	for _, u := range shellScripts(page, body) {
		paths = append(paths, u.Path)
	}
	sort.Strings(paths)
	return strings.Join(paths, " ")
}

// scriptSrc matches the scripts (and preloaded modules) a page loads.
var scriptSrc = regexp.MustCompile(`(?i)<(?:script[^>]+src|link[^>]+rel="?modulepreload"?[^>]+href)\s*=\s*["']([^"']+)["']`)

// shellScripts returns the URLs of the scripts a shell loads.
func shellScripts(page *url.URL, body []byte) []*url.URL {
	var out []*url.URL
	for _, m := range scriptSrc.FindAllSubmatch(body, -1) {
		if u, err := page.Parse(string(m[1])); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// maxScriptPaths bounds the paths named in scripts that are fetched.
const maxScriptPaths = 120

// apiPrefix marks paths under an API, fetched after the pages.
var apiPrefix = regexp.MustCompile(`(?i)^/(?:api|rest|graphql|v\d+)(?:/|$)`)

// fetchScriptPaths fetches, with GET, the paths the app's scripts name
// that the crawl didn't reach, and keeps what they show: each is a page
// the checks can see, and an HTML page's forms and links are collected as
// the crawl's are. Static files, and paths the safety filter holds (a
// sign-out, a password change), aren't fetched.
func (r *renderRun) fetchScriptPaths(ctx context.Context, page *url.URL, paths []string) {
	env := r.env
	known := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		known[ex.Request.URL.Path] = true
	}
	var pages []*httpx.Exchange
	fetched := 0
	// Server pages first (/profile), then API paths.
	paths = slices.Clone(paths)
	sort.SliceStable(paths, func(i, j int) bool { return !apiPrefix.MatchString(paths[i]) && apiPrefix.MatchString(paths[j]) })
	for _, p := range paths {
		if fetched >= maxScriptPaths || ctx.Err() != nil {
			break
		}
		u, err := page.Parse(p)
		if err != nil || known[u.Path] || staticExt.MatchString(u.Path) || !facts.UnderTarget(env, u) {
			continue
		}
		known[u.Path] = true
		if inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() {
			continue
		}
		fetched++
		ex, err := env.HTTP.Get(ctx, u.String())
		if err == nil {
			env.Log.Debug("path named in a script", "url", u.String(), "status", ex.Response.StatusCode)
		}
		if err != nil || ex.Response.StatusCode >= 400 {
			continue
		}
		// The app's own route, answered with its shell (a single-page
		// app serves it for any path): not a page of its own.
		if shell := r.shellBody[normalize(page)]; shell != nil && bytes.Equal(ex.Body, shell) {
			continue
		}
		pages = append(pages, ex)
		r.linked[u.Path] = true
		if isHTML(ex) {
			links, forms := htmlx.ParseLinks(u, ex.Body)
			for _, f := range forms {
				if !sameOrigin(env.Target, f.Action) {
					continue
				}
				r.linked[f.Action.Path] = true
				r.points.add(inject.FromForm(f, "script-path@"+u.String())...)
				if k := formKey(f); !r.knownForms[k] {
					r.knownForms[k] = true
					r.forms = append(r.forms, facts.Form{Page: u, Form: f})
				}
			}
			for _, l := range links {
				if facts.UnderTarget(env, l.URL) && r.points.follow(l) {
					r.points.add(inject.FromURL(l.URL, "script-path@"+u.String())...)
				}
			}
		}
	}
	if len(pages) > 0 {
		engine.Append(env.KB, facts.Pages, pages...)
		env.Log.Debug("paths named in scripts", "fetched", fetched, "pages", len(pages))
	}
}
