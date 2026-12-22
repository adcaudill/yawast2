package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Forbidden{}) }

const ruleForbiddenBypass = "http.forbidden.bypass"

// maxForbiddenTargets bounds the refused URLs tried.
const maxForbiddenTargets = 20

// Forbidden tries to reach what the site refuses (401, 403, or a redirect
// to sign in) another way,
// as the rules in front of an application often match a path as written
// while the application reads it differently, or trust headers anyone can
// send:
//
//   - the path written another way: a trailing / or /., a leading //, a
//     matrix parameter (..;/ and ;/, which Tomcat and Spring drop), %2e
//     segments, a URL-encoded space, tab, line feed, or carriage return
//     (Spring Security's regex matchers, CVE-2022-22978), upper case, a
//     .json suffix; a leading /. or /yw/..; (Apache Shiro, CVE-2010-3863
//     and CVE-2020-1957);
//   - after an open directory and ../ (/res/../admin), which a rule that
//     lets the directory through by its prefix passes (TeamCity,
//     CVE-2024-27199): the site's own static directories, then common ones;
//   - a front end's rewrite headers (X-Original-URL, X-Rewrite-URL) naming
//     the path, on a request for /;
//   - the client's address as loopback, in the headers proxies set
//     (X-Forwarded-For, X-Real-IP, X-Client-IP, X-Custom-IP-Authorization,
//     Forwarded, and GPUStack's X-GPUStack-Real-IP, CVE-2026-102895), for
//     rules that allow localhost;
//   - the HEAD method, where a security constraint names only GET and POST
//     (JBoss EAP 4.3 and 5.0's JMX console, CVE-2010-0738: HEAD runs the
//     console's actions): a 2xx whose Content-Length isn't the refusal's,
//     where a HEAD for a path that doesn't exist isn't answered so;
//   - a public path in the Host header (Host: example.com/login?yw=):
//     Starlette before 1.0.1 builds request.url from the Host header and
//     the path, so its path is the public one, while the router routes the
//     real one, and middleware that lets public paths through by
//     request.url passes it (CVE-2026-48710, "BadHost"; FastAPI
//     applications, LiteLLM, vLLM). Sent by hand: Go's client refuses
//     such a Host header.
//
// A way that gets a page (2xx) counts when the page isn't the refusal, nor
// the home page, nor what the same way gets for a path that doesn't exist
// (a catch-all route, a single-page app's shell). Only GET requests; the
// refusals are those the scan saw for plain URLs (crawled pages, files it
// asked for), not for its payloads (a firewall's block).
type Forbidden struct{}

func (Forbidden) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.forbidden-bypass",
		Name: "Access rules bypassed (401, 403)",
		Description: "Requests URLs the site refused (401, 403, or a redirect to sign in) with the path written " +
			"other ways, after an open directory and ../, with a front end's rewrite headers, and with loopback " +
			"client-address headers, and reports a page that comes back where a path that doesn't exist doesn't.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"access-control"},
		Rules:         []string{ruleForbiddenBypass},
	}
}

// bypass is one way of asking for a path: a URL (from the path) and
// headers.
type bypass struct {
	name    string
	path    func(p string) string // the request's path (escaped)
	headers func(p string) map[string]string
	// host, if set, is the Host header to send for the site's own host
	// (the request is written by hand).
	host func(h string) string
	// method, if set, replaces GET.
	method string
	// replaces says the way names no page of its own (the last segment
	// becomes spaces): it can't be held to a sibling's answer, so a
	// sibling that doesn't exist must be refused instead, and this
	// answered (the rule guards the directory, and the way isn't held).
	replaces bool
}

var bypasses = []bypass{
	{name: "trailing slash", path: func(p string) string { return strings.TrimSuffix(p, "/") + "/" }},
	{name: "trailing /.", path: func(p string) string { return strings.TrimSuffix(p, "/") + "/." }},
	{name: "leading //", path: func(p string) string { return "/" + p }},
	// A rule matching the path as written misses it with /. before it, or
	// a segment and ..; (which Tomcat drops), which the container resolves
	// (Apache Shiro: CVE-2010-3863's /./, CVE-2020-1957's /x/..;/).
	{name: "leading /.", path: func(p string) string { return "/." + p }},
	{name: "leading segment and ..;", path: func(p string) string { return "/yw/..;" + p }},
	{name: "matrix ..;/", path: func(p string) string { return withLast(p, func(last string) string { return "..;/" + last }) }},
	{name: "matrix ;/", path: func(p string) string { return withLast(p, func(last string) string { return ";/" + last }) }},
	{name: "%2e segment", path: func(p string) string { return withLast(p, func(last string) string { return "%2e/" + last }) }},
	{name: "encoded space", path: func(p string) string { return strings.TrimSuffix(p, "/") + "%20" }},
	{name: "encoded tab", path: func(p string) string { return strings.TrimSuffix(p, "/") + "%09" }},
	// Spring Security's regexMatchers before 5.6.4 (CVE-2022-22978): "."
	// doesn't match a line break, so "/admin/.*" misses /admin/x%0a.
	{name: "encoded line feed", path: func(p string) string { return strings.TrimSuffix(p, "/") + "%0a" }},
	{name: "encoded carriage return", path: func(p string) string { return strings.TrimSuffix(p, "/") + "%0d" }},
	{name: "upper case", path: func(p string) string { return withLast(p, strings.ToUpper) }},
	// Apache Shiro guarding /admin/* (one segment), behind Spring: a
	// semicolon encoded before the last segment cuts the path Shiro
	// matches to /admin/ (before 1.6.0, CVE-2020-13933); a slash encoded
	// twice in it makes two segments to Shiro, which decodes twice (before
	// 1.5.3, CVE-2020-11989); a segment of spaces is trimmed away by Shiro
	// (before 1.7.1, CVE-2020-17523). Spring routes each to the page.
	{name: "double-encoded slash in the last segment", path: func(p string) string {
		return withLast(p, func(last string) string { return last + "%252fyw" })
	}},
	{name: "encoded ; before the last segment", path: func(p string) string {
		return withLast(p, func(last string) string { return "%3b" + last })
	}},
	{name: "a segment of spaces", replaces: true, path: func(p string) string {
		return withLast(p, func(string) string { return "%20" })
	}},
	// A rule matching a path's start as written ("/api/v1/" needs a
	// session) misses it with its first segment in upper case, which a
	// router matching without case still routes (Flowise before 1.8.1,
	// CVE-2024-31621: /API/V1/...).
	{name: "upper case first segment", path: func(p string) string {
		rest := strings.TrimPrefix(p, "/")
		first, tail, _ := strings.Cut(rest, "/")
		if tail == "" && !strings.HasSuffix(rest, "/") {
			return "/" + strings.ToUpper(first) // one segment: the same as "upper case"
		}
		return "/" + strings.ToUpper(first) + "/" + tail
	}},
	{name: ".json suffix", path: func(p string) string { return strings.TrimSuffix(p, "/") + ".json" }},
	{name: "X-Original-URL", path: func(string) string { return "/" },
		headers: func(p string) map[string]string { return map[string]string{"X-Original-URL": p} }},
	{name: "X-Rewrite-URL", path: func(string) string { return "/" },
		headers: func(p string) map[string]string { return map[string]string{"X-Rewrite-URL": p} }},
	{name: "HEAD method", path: func(p string) string { return p }, method: http.MethodHead},
	{name: "path in the Host header (/)", path: func(p string) string { return p },
		host: func(h string) string { return h + "/?yw=" }},
	{name: "path in the Host header (/login)", path: func(p string) string { return p },
		host: func(h string) string { return h + "/login?yw=" }},
	{name: "path in the Host header (/health)", path: func(p string) string { return p },
		host: func(h string) string { return h + "/health?yw=" }},
	{name: "loopback client address", path: func(p string) string { return p },
		headers: func(string) map[string]string {
			return map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1", "X-Client-IP": "127.0.0.1",
				"X-Custom-IP-Authorization": "127.0.0.1", "X-Originating-IP": "127.0.0.1", "Forwarded": "for=127.0.0.1",
				"X-GPUStack-Real-IP": "127.0.0.1"}
		}},
}

// withLast applies f to a path's last segment (/a/b becomes /a/f(b)).
func withLast(p string, f func(string) string) string {
	p = strings.TrimSuffix(p, "/")
	i := strings.LastIndexByte(p, '/')
	return p[:i+1] + f(p[i+1:])
}

// plainPath is a path the scan asked for as is: letters, digits, and the
// usual punctuation; nothing a payload carries.
// rootSimilarity is the share of lines an answer from the site's root
// shares with the root's page, past which it is that page.
const rootSimilarity = 0.9

var plainPath = regexp.MustCompile(`^/[\w\-./~]*$`)

func (Forbidden) Run(ctx context.Context, env *engine.Env) error {
	targets := refusedURLs(ctx, env)
	if len(targets) == 0 {
		return nil
	}
	base := *env.Target
	base.Path, base.RawPath, base.RawQuery, base.Fragment = "/", "", "", ""
	var homeCmp *inject.Comparer
	home, err1 := env.HTTP.Get(ctx, base.String())
	home2, err2 := env.HTTP.Get(ctx, base.String())
	if err1 == nil && err2 == nil {
		homeCmp = inject.NewComparer(home, home2)
	}
	prefixes := publicPrefixBypasses(env)
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Asked for again as it was: a page served now isn't refused (it
		// was fetched before signing in, or refused for the moment), and
		// no way of asking for it bypasses anything.
		if again, err := env.HTTP.Get(ctx, t.Request.URL.String()); err == nil && again.Response.StatusCode >= 200 && again.Response.StatusCode < 300 {
			continue
		}
		p := t.Request.URL.Path
		// A sibling that doesn't exist, for the control.
		missing := strings.TrimSuffix(p[:strings.LastIndexByte(strings.TrimSuffix(p, "/"), '/')+1], "/") + "/yw" + strings.ToLower(inject.Letters(8))
		for _, b := range append(append([]bypass(nil), bypasses...), prefixes...) {
			ex := tryBypass(ctx, env, t.Request.URL, b, p)
			if b.method == http.MethodHead {
				if headBypassed(ctx, env, t, b, ex, missing) {
					emitBypass(env, t, b, ex, p)
					break
				}
				continue
			}
			if ex == nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 || len(ex.Body) == 0 {
				continue
			}
			if string(ex.Body) == string(t.Body) || (homeCmp != nil && homeCmp.Same(ex, home)) {
				continue
			}
			// A header naming the path, sent to the site's root: the root's
			// own page, changed meanwhile (BookStack's lists the latest
			// activity, which the scan's other checks add to), isn't the
			// refused one.
			if b.path != nil && b.path(p) == "/" && home != nil && inject.LineSimilarity(ex.Body, home.Body) >= rootSimilarity {
				continue
			}
			if b.replaces {
				// The sibling that doesn't exist, asked for as it is, must be
				// refused: the rule guards what's there, and the way passed it.
				plain, err := env.HTTP.Get(ctx, t.Request.URL.Scheme+"://"+t.Request.URL.Host+missing)
				if err != nil || !refusedHere(plain) {
					continue
				}
			} else if ctl := tryBypass(ctx, env, t.Request.URL, b, missing); ctl != nil && ctl.Response.StatusCode >= 200 && ctl.Response.StatusCode < 300 {
				ctl2 := tryBypass(ctx, env, t.Request.URL, b, missing)
				if string(ex.Body) == string(ctl.Body) || (ctl2 != nil && inject.NewComparer(ctl, ctl2).Same(ex, ctl)) {
					continue // the way gets this page for anything
				}
			}
			emitBypass(env, t, b, ex, p)
			break
		}
	}
	return nil
}

// publicDirs are directories sites commonly leave open (static files),
// tried after the site's own.
var publicDirs = []string{"/static", "/css", "/js", "/images", "/img", "/res", "/resources", "/public", "/assets"}

// maxPublicPrefixes bounds the public directories tried before each path.
const maxPublicPrefixes = 10

// publicPrefixBypasses are the refused path after an open directory and
// ../ (/res/../admin/diagnostic.jsp), sent as written: a rule that lets the
// directory through by its prefix passes it, and the server resolves the
// ../ after (TeamCity's /res/, CVE-2024-27199; DataEase's /geo/,
// CVE-2024-56511). The directories are the top-level ones the site's own
// files come from, then the usual ones.
func publicPrefixBypasses(env *engine.Env) []bypass {
	var dirs []string
	add := func(d string) {
		if d != "" && d != "/" && !slices.Contains(dirs, d) && len(dirs) < maxPublicPrefixes {
			dirs = append(dirs, d)
		}
	}
	for _, c := range aliasCandidates(env) {
		if staticFile.MatchString(c[1]) {
			add("/" + strings.SplitN(strings.TrimPrefix(c[0], "/"), "/", 2)[0])
		}
	}
	for _, d := range publicDirs {
		add(d)
	}
	var out []bypass
	for _, d := range dirs {
		out = append(out, bypass{name: "open directory " + d + "/../", path: func(p string) string { return d + "/.." + p }})
	}
	return out
}

// tryBypass requests path p of u's site in way b.
func tryBypass(ctx context.Context, env *engine.Env, u *url.URL, b bypass, p string) *httpx.Exchange {
	raw := b.path(p)
	target := u.Scheme + "://" + u.Host + raw
	method := http.MethodGet
	if b.method != "" {
		method = b.method
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil
	}
	if b.host != nil {
		host := b.host(u.Host)
		hdr := "GET " + raw + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + env.HTTP.UserAgent() +
			"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
		req.Header.Set("Host", host)
		ex, err := env.HTTP.SendRaw(ctx, u, []byte(hdr), req)
		if err != nil {
			return nil
		}
		return ex
	}
	// The path as written: %2e and %20 kept, // not cleaned. A path that
	// starts with // can only be sent in absolute form (GET
	// http://host//admin), which servers must accept.
	if strings.HasPrefix(raw, "//") {
		req.URL.Opaque = "//" + u.Host + raw
	} else {
		req.URL.Opaque = raw
	}
	if b.headers != nil {
		for k, v := range b.headers(p) {
			req.Header.Set(k, v)
		}
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// refusedHere reports whether ex refuses the request: 401, 403, or a redirect
// to sign in.
func refusedHere(ex *httpx.Exchange) bool {
	st := ex.Response.StatusCode
	return st == http.StatusUnauthorized || st == http.StatusForbidden || redirectsToSignIn(ex)
}

// redirectsToSignIn reports whether ex redirects to a sign-in page on the
// same site (redirectbody.go's toSignIn): a page refused by sending the
// browser to sign in (TeamCity, Shiro's loginUrl, Openfire's console).
func redirectsToSignIn(ex *httpx.Exchange) bool {
	if st := ex.Response.StatusCode; st < 300 || st >= 400 {
		return false
	}
	loc, err := ex.Response.Location()
	if err != nil || !strings.EqualFold(loc.Host, ex.Request.URL.Host) {
		return false
	}
	// A session in the path (/login;jsessionid=...) isn't part of its name.
	path, _, _ := strings.Cut(loc.Path, ";")
	return toSignIn(ex.Request.URL, path)
}

// refusedURLs are the plain GET URLs the site refused (401, 403, or a
// redirect to sign in): crawled pages, the refusals the scan received, and
// the API requests rendered pages made that the browser was refused
// (fetched again, without their query: a single-page application's API
// is called by its script, not the scan), one per path, the target's site
// only, nothing that looks destructive; those the site links to first.
func refusedURLs(ctx context.Context, env *engine.Env) []*httpx.Exchange {
	var all []*httpx.Exchange
	all = append(all, facts.SortedPages(env.KB)...)
	all = append(all, env.HTTP.Refused()...)
	fetched := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		u, err := url.Parse(r.URL)
		if err != nil || r.Method != http.MethodGet || (r.Status != http.StatusUnauthorized && r.Status != http.StatusForbidden) ||
			!strings.EqualFold(u.Host, env.Target.Host) || fetched[u.Path] || len(fetched) >= maxForbiddenTargets {
			continue
		}
		fetched[u.Path] = true
		u.RawQuery, u.Fragment = "", ""
		if inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() {
			continue
		}
		if ex, err := env.HTTP.Get(ctx, u.String()); err == nil {
			all = append(all, ex)
		}
	}
	seen := map[string]bool{}
	var out []*httpx.Exchange
	for _, ex := range all {
		u := ex.Request.URL
		st := ex.Response.StatusCode
		if (st != http.StatusUnauthorized && st != http.StatusForbidden && !redirectsToSignIn(ex)) || ex.Request.Method != http.MethodGet ||
			u.RawQuery != "" || !plainPath.MatchString(u.Path) || u.Path == "/" || !strings.EqualFold(u.Host, env.Target.Host) ||
			seen[u.Path] || inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() {
			continue
		}
		seen[u.Path] = true
		out = append(out, ex)
	}
	// Paths the site's own pages link to first (its pages, refused), then
	// those the scan guessed (files it asked for); each by path.
	linked := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		links, _ := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, l := range links {
			if strings.EqualFold(l.Host, env.Target.Host) {
				linked[l.Path] = true
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := linked[out[i].Request.URL.Path], linked[out[j].Request.URL.Path]
		if li != lj {
			return li
		}
		return out[i].Request.URL.Path < out[j].Request.URL.Path
	})
	if len(out) > maxForbiddenTargets {
		out = out[:maxForbiddenTargets]
	}
	return out
}

// emitBypass reports t reached in way b (ex).
func emitBypass(env *engine.Env, t *httpx.Exchange, b bypass, ex *httpx.Exchange, p string) {
	ev := ex.Evidence()
	ev.Label = "With the " + b.name
	ev.Data = map[string]string{"technique": b.name, "refused_status": strconv.Itoa(t.Response.StatusCode),
		"status": strconv.Itoa(ex.Response.StatusCode), "request": ex.Request.URL.RequestURI()}
	if b.method != "" {
		ev.Data["method"] = b.method
		ev.Data["content_length"] = strconv.FormatInt(headLength(ex), 10)
	}
	if b.host != nil {
		ev.Data["headers"] = "Host: " + b.host(t.Request.URL.Host)
	}
	if b.headers != nil {
		var hs []string
		for k, v := range b.headers(p) {
			hs = append(hs, k+": "+v)
		}
		sort.Strings(hs)
		ev.Data["headers"] = strings.Join(hs, "; ")
	}
	ev.Related = append(ev.Related, t.Exchange("The refusal"))
	env.Emit(finding.Finding{
		RuleID: ruleForbiddenBypass, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: t.Request.URL.String(), Method: http.MethodGet},
		Evidence: ev,
	})
}

// headBypassed reports whether a HEAD (ex) got past t's refusal: a 2xx
// whose Content-Length isn't the refusal's, where a HEAD for a sibling
// that doesn't exist isn't answered so.
func headBypassed(ctx context.Context, env *engine.Env, t *httpx.Exchange, b bypass, ex *httpx.Exchange, missing string) bool {
	if ex == nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 {
		return false
	}
	n := headLength(ex)
	if n <= 0 || n == int64(len(t.Body)) {
		return false
	}
	ctl := tryBypass(ctx, env, t.Request.URL, b, missing)
	return ctl == nil || ctl.Response.StatusCode < 200 || ctl.Response.StatusCode >= 300 || headLength(ctl) != n
}

// headLength is a HEAD response's Content-Length header (the client's
// field reflects the body read, none), or -1.
func headLength(ex *httpx.Exchange) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(ex.Response.Header.Get("Content-Length")), 10, 64)
	if err != nil {
		return -1
	}
	return n
}
