// Package redirect detects open redirects: parameters that send the browser
// to any URL they are given.
package redirect

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	rule = "inject.redirect.open"
	// ruleForm is a redirect only a form with an anti-forgery token
	// reaches: another site can't start it.
	ruleForm = "inject.redirect.open.form"
)

// Check sends a URL on a marker host through parameters that look like
// redirect targets (and asks for //<marker host> as the path, CVE-2018-14574
// in Django), and confirms a redirect to that host: by the Location
// header (resolved as a browser does, including protocol-relative and
// backslash forms), a meta refresh, or a script assigning the location. The
// marker host is under .invalid, so nothing is ever contacted.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.redirect",
		Name: "Open redirect",
		Description: "Sends a URL on a marker host through redirect-like parameters and confirms a redirect to it " +
			"(Location header, meta refresh, or script).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "redirect"},
		Rules:         []string{rule, ruleForm},
	}
}

// redirectNames are parameter names commonly holding a redirect target.
var redirectNames = map[string]bool{
	"url": true, "uri": true, "u": true, "next": true, "return": true, "returnto": true, "return_to": true,
	"returnurl": true, "return_url": true, "returnuri": true, "redirect": true, "redirect_to": true,
	"redirecturl": true, "redirect_url": true, "redirect_uri": true, "redir": true, "r": true, "goto": true,
	"go": true, "to": true, "target": true, "dest": true, "destination": true, "continue": true, "forward": true,
	"out": true, "link": true, "back": true, "backurl": true, "callback": true, "success_url": true, "ref": true,
	"from": true, "page": true, "view": true, "path": true, "location": true, "site": true, "checkout_url": true,
	"service": true, "relaystate": true, "fallback": true, "landing": true, "exit": true, "jump": true, "nav": true,
}

// testable reports a parameter a redirect target can be sent in.
func testable(p inject.Point) bool {
	return p.Location == inject.LocQuery || p.Location == inject.LocForm || p.Location == inject.LocMultipart
}

// candidate reports whether p looks like a redirect target: by name, or by
// its value being a URL or an absolute path. Candidates get every payload;
// other parameters, the plain URL only (yawast-ng tested every parameter:
// names like dest_path or continue_to are endless).
func candidate(p inject.Point) bool {
	name := strings.ToLower(p.Name)
	if redirectNames[name] || strings.Contains(name, "redirect") || strings.Contains(name, "return") || strings.HasSuffix(name, "url") {
		return true
	}
	v := strings.ToLower(p.Value)
	return strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "//") ||
		strings.HasPrefix(v, "/")
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	if f := pathRedirect(ctx, env); f != nil {
		env.Emit(*f)
	}
	if f := refererRedirect(ctx, env); f != nil {
		env.Emit(*f)
	}
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !testable(p) || !env.AllowsPoint(p) {
			continue
		}
		if f := testPoint(ctx, env, p, candidate(p)); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// payloads returns the redirect targets to try for host (the marker host)
// against the site at site (scheme and host of the page): a plain absolute
// URL, then forms that slip past common validation (protocol-relative,
// backslash, and checks that the URL starts with the site's origin), and,
// for a parameter with a value, the marker host carrying that value in its
// query, which passes a check that the target merely contains it (DVWA's
// strpos($redirect, "info.php")).
func payloads(host string, site *url.URL, original string) []string {
	origin := site.Scheme + "://" + site.Host
	list := []string{
		"https://" + host + "/",
		"//" + host + "/",
		`/\` + host + "/",
		origin + "@" + host + "/",
		site.Scheme + "://" + site.Hostname() + "." + host + "/",
	}
	if original != "" && !strings.Contains(original, host) {
		list = append(list, "https://"+host+"/?"+original)
	}
	return list
}

func testPoint(ctx context.Context, env *engine.Env, p inject.Point, all bool) *finding.Finding {
	host := "yw" + strings.ToLower(inject.Letters(10)) + ".invalid"
	list := payloads(host, p.URL, p.Value)
	if !all {
		list = list[:1]
	}
	for i, payload := range list {
		// After the plain URL: the evasions only where the value is a
		// redirect's target (a same-site value, the original with a token,
		// sent the browser there), which validation's own checks (the
		// site's origin, a page it must contain) let through.
		if i == 1 && !isSink(ctx, env, p) {
			return nil
		}
		req, err := p.Build(ctx, payload, inject.Replace)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		how, highlight, conf := redirectsTo(ex, host)
		if how == "" {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = highlight
		ev.Data = map[string]string{"redirect": how}
		id := rule
		if inject.GuardedByToken(p) {
			id = ruleForm
			ev.Data["guarded_by"] = "the form's anti-forgery token: another site can't make a visitor's browser submit it"
		}
		return &finding.Finding{
			RuleID:     id,
			Confidence: conf,
			Location:   finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence:   ev,
		}
	}
	return nil
}

// maxDirRedirects bounds the site's directories asked for after
// //<host>/%2e%2e.
const maxDirRedirects = 4

// pathRedirect asks for //<marker host>, and //<marker host>/, at the site's
// root: a server that redirects one to the other, adding the slash
// (Django's CommonMiddleware before 2.0.8 and 1.11.15, CVE-2018-14574, where
// a catch-all pattern makes the slashed path exist) or stripping it
// (Jupyter Notebook before 6.1.5, CVE-2020-26215), sends the browser to
// that host. Then //<marker host>/%2e%2e, and the same before a few of the
// site's directories, without the slash: the server resolves the path to
// the root or the directory and, redirecting to add the slash, writes the
// path as it was asked for (Tomcat's default servlet before 9.0.12, 8.5.34
// and 7.0.91, CVE-2018-11784; serve-static before 1.7.2, CVE-2015-1164;
// aiohttp's normalize_path_middleware before 3.7.4, CVE-2021-21330;
// fastify-static before 4.2.4, CVE-2021-22963).
func pathRedirect(ctx context.Context, env *engine.Env) *finding.Finding {
	host := "yw" + strings.ToLower(inject.Letters(10)) + ".invalid"
	type form struct{ path, raw, how string }
	forms := []form{
		{"//" + host, "", "//<host> sent to //<host>/ (Django's CommonMiddleware before 2.0.8 and 1.11.15, CVE-2018-14574, " +
			"does this where a catch-all URL pattern makes the slashed path exist)"},
		{"//" + host + "/", "", "//<host>/ sent to //<host>, its trailing slash stripped (Jupyter Notebook before 6.1.5, " +
			"CVE-2020-26215)"},
	}
	for _, d := range append([]string{""}, siteDirs(env)...) {
		what := "the root"
		if d != "" {
			what = "the directory " + d
		}
		forms = append(forms, form{"//" + host + "/.." + d, "//" + host + "/%2e%2e" + d,
			"//<host>/%2e%2e" + d + " (" + what + ") sent to //<host>/%2e%2e" + d + "/, the path as written with the " +
				"slash added (Tomcat before 9.0.12, 8.5.34 and 7.0.91, CVE-2018-11784; serve-static before 1.7.2, " +
				"CVE-2015-1164; aiohttp's normalize_path_middleware before 3.7.4, CVE-2021-21330; fastify-static " +
				"before 4.2.4, CVE-2021-22963)"})
	}
	for _, v := range forms {
		u := url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: v.path, RawPath: v.raw}
		// In Path, not Opaque: Go sends a path starting with // as written,
		// where an opaque one would become an absolute URL.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.Target.String(), nil)
		if err != nil {
			return nil
		}
		req.URL = &u
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		how, highlight, conf := redirectsTo(ex, host)
		if how == "" {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = v.path
		if v.raw != "" {
			ev.Payload = v.raw
		}
		ev.Highlight = highlight
		ev.Data = map[string]string{"redirect": how, "in": "the path: " + v.how}
		return &finding.Finding{RuleID: rule, Confidence: conf,
			Location: finding.Location{URL: env.Target.Scheme + "://" + env.Target.Host + "/", Method: http.MethodGet, Parameter: "path", ParameterIn: "path"},
			Evidence: ev}
	}
	return nil
}

// maxRefererRedirects bounds the redirects resent with a Referer.
const maxRefererRedirects = 10

// refererRedirect resends the GET redirects the scan saw on the site
// (crawled pages, redirects answered) with a Referer naming a marker host,
// as a URL and as //host/: a redirect "back" to wherever the visitor came
// from (a language switch, a sign-out) that takes the Referer as it is
// sends the browser there (Koa's ctx.redirect('back') before 2.16.2,
// CVE-2025-8129; //host/ past 2.16.2's check, CVE-2025-62595).
func refererRedirect(ctx context.Context, env *engine.Env) *finding.Finding {
	host := "yw" + strings.ToLower(inject.Letters(10)) + ".invalid"
	var urls []string
	seen := map[string]bool{}
	var all []*httpx.Exchange
	all = append(all, facts.SortedPages(env.KB)...)
	all = append(all, env.HTTP.Redirects()...)
	for _, ex := range all {
		u := ex.Request.URL
		st := ex.Response.StatusCode
		if ex.Request.Method != http.MethodGet || st < 300 || st >= 400 || !strings.EqualFold(u.Host, env.Target.Host) ||
			seen[u.String()] || inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() || len(urls) >= maxRefererRedirects {
			continue
		}
		seen[u.String()] = true
		urls = append(urls, u.String())
	}
	for _, u := range urls {
		for _, ref := range []string{"https://" + host + "/", "//" + host + "/"} {
			if ctx.Err() != nil {
				return nil
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil
			}
			req.Header.Set("Referer", ref)
			ex, err := env.HTTP.Do(req)
			if err != nil {
				continue
			}
			how, highlight, conf := redirectsTo(ex, host)
			if how == "" {
				continue
			}
			ev := ex.Evidence()
			ev.Payload = "Referer: " + ref
			ev.Highlight = highlight
			ev.Data = map[string]string{"redirect": how, "in": "the Referer header: the page redirects back to where the " +
				"visitor came from, as the Referer says, even another site (Koa's ctx.redirect('back') before 2.16.2, " +
				"CVE-2025-8129, and //host/ before 2.16.3, CVE-2025-62595)"}
			return &finding.Finding{RuleID: rule, Confidence: conf,
				Location: finding.Location{URL: u, Method: http.MethodGet, Parameter: "Referer", ParameterIn: string(inject.LocHeader)},
				Evidence: ev}
		}
	}
	return nil
}

// siteDirs are the site's own directories below the root (those of the
// pages it served, without the trailing slash), the deepest first: those a
// server redirects to add the slash.
func siteDirs(env *engine.Env) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u *url.URL) {
		if !strings.EqualFold(u.Host, env.Target.Host) {
			return
		}
		p := u.EscapedPath()
		for {
			i := strings.LastIndexByte(strings.TrimSuffix(p, "/"), '/')
			if i <= 0 {
				return
			}
			p = p[:i]
			if !seen[p] && dirName.MatchString(p) {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if st := ex.Response.StatusCode; st >= 200 && st < 300 {
			add(ex.Request.URL)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.Count(out[i], "/") > strings.Count(out[j], "/") })
	if len(out) > maxDirRedirects {
		out = out[:maxDirRedirects]
	}
	return out
}

// dirName is a directory path worth asking for: plain segments.
var dirName = regexp.MustCompile(`^(?:/[\w\-.~]+)+$`)

// targetHost resolves a redirect target against base as a browser does
// (backslashes count as slashes in special schemes) and returns its host.
func targetHost(base *url.URL, target string) string {
	target = strings.TrimSpace(strings.ReplaceAll(target, `\`, "/"))
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return strings.ToLower(base.ResolveReference(u).Hostname())
}

var (
	// metaRefreshURL matches the URL of a refresh, with or without the
	// optional "url=" (HTML: "0; url=/x" and "0;/x" are both valid).
	metaRefreshURL = regexp.MustCompile(`(?i)^\s*\d*(?:\.\d*)?\s*[;,]\s*(?:url\s*=\s*)?['"]?([^'"\s]+)`)
	// scriptRedirect matches a script sending the browser to a string
	// literal: location = "...", location.href = "...", location.replace(...),
	// location.assign(...), window.open is not a redirect.
	scriptRedirect = regexp.MustCompile(`(?i)location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']`)
)

// redirectsTo reports how the response sends the browser to host: the
// Location header of a 3xx response, a meta refresh, or a script.
func redirectsTo(ex *httpx.Exchange, host string) (how, highlight string, conf finding.Confidence) {
	base := ex.Request.URL
	if s := ex.Response.StatusCode; s >= 300 && s < 400 {
		if loc := ex.Response.Header.Get("Location"); loc != "" && targetHost(base, loc) == host {
			return "Location header", "Location: " + loc, finding.ConfidenceCertain
		}
	}
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "html") {
		return "", "", 0
	}
	z := html.NewTokenizer(strings.NewReader(string(ex.Body)))
	inScript := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", "", 0
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			inScript = tag == "script"
			if tag != "meta" {
				continue
			}
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs[strings.ToLower(string(k))] = string(v)
			}
			if strings.EqualFold(attrs["http-equiv"], "refresh") {
				if m := metaRefreshURL.FindStringSubmatch(attrs["content"]); m != nil && targetHost(base, m[1]) == host {
					return "meta refresh", string(z.Raw()), finding.ConfidenceCertain
				}
			}
		case html.EndTagToken:
			inScript = false
		case html.TextToken:
			if !inScript {
				continue
			}
			for _, m := range scriptRedirect.FindAllStringSubmatch(string(z.Text()), -1) {
				target := m[1] + m[2]
				if targetHost(base, target) == host {
					return "script", m[0], finding.ConfidenceFirm
				}
			}
		}
	}
}

// isSink reports whether p's value is where the response sends the browser:
// the original value (or "/") with a token added, same-site, comes back in
// the Location header of a redirect, a meta refresh, or a script's
// redirect.
func isSink(ctx context.Context, env *engine.Env, p inject.Point) bool {
	token := "yw" + strings.ToLower(inject.Letters(8))
	v := p.Value
	switch {
	case v == "":
		v = "/" + token
	case strings.Contains(v, "?"):
		v += "&yw=" + token
	case strings.HasPrefix(v, "/") || strings.HasPrefix(strings.ToLower(v), "http"):
		v += "?yw=" + token
	default:
		v += token
	}
	req, err := p.Build(ctx, v, inject.Replace)
	if err != nil {
		return true
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return true // nothing known: try them
	}
	if s := ex.Response.StatusCode; s >= 300 && s < 400 && strings.Contains(ex.Response.Header.Get("Location"), token) {
		return true
	}
	body := string(ex.Body)
	for _, m := range metaRefreshTag.FindAllString(body, -1) {
		if strings.Contains(m, token) {
			return true
		}
	}
	for _, m := range scriptRedirect.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1]+m[2], token) {
			return true
		}
	}
	return false
}

// metaRefreshTag is a meta refresh element.
var metaRefreshTag = regexp.MustCompile(`(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*>`)
