package web

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/csp"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JSONP{}) }

const (
	ruleJSONPArbitrary = "http.jsonp.arbitrary"
	ruleJSONPCallback  = "http.jsonp.callback"
)

// maxJSONPEndpoints bounds the endpoints tried.
var maxJSONPEndpoints = 30

// JSONP finds endpoints on the site that wrap their answer in a function
// named by the request (JSONP): any page, anywhere, can load them as a
// script. Where the callback is written back as sent, with any characters,
// the endpoint runs whatever script the request carries, and a
// Content-Security-Policy that trusts the site's own scripts ('self')
// trusts that too; where it's limited to a function name, a page can still
// call the site's own functions with its data.
//
// Candidates: URLs in the pages and scripts with a callback parameter
// (callback, cb, jsonp, jsoncallback, ...), resolved against the script and
// the pages that load it, and the site's JSON endpoints, with callback
// added. Each is sent a callback of a random name; one whose answer starts
// with it, then "(", is JSONP. Then a callback with ";", "=", "(", and
// "//", written back whole, is arbitrary script.
type JSONP struct{}

func (JSONP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.jsonp",
		Name: "JSONP endpoints",
		Description: "Finds endpoints that wrap their answer in a function the request names (from callback URLs " +
			"in the pages and scripts, and the site's JSON endpoints), and reports those that write back any script, " +
			"which a Content-Security-Policy trusting 'self' trusts too.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"javascript", "csp"},
		Rules:         []string{ruleJSONPArbitrary, ruleJSONPCallback},
	}
}

var (
	callbackParam = regexp.MustCompile(`(?i)^(?:callback|cb|jsonp|jsoncallback|jsonpcallback|callbackname|_callback|jsonp_callback|call)$`)
	// callbackURL is a quoted URL with a callback parameter.
	callbackURL = regexp.MustCompile(`(?i)["'` + "`" + `]([^"'` + "`" + `\s<>]*[?&](?:callback|cb|jsonp|jsoncallback|jsonpcallback|callbackname|_callback|jsonp_callback)=[^"'` + "`" + `\s<>]*)["'` + "`" + `]`)
	// jsonpPreamble is what may come before the callback: whitespace,
	// /**/ (which stops a Flash content-sniffing attack), and a guard
	// that the function exists.
	jsonpPreamble = regexp.MustCompile(`^(?:\s|/\*\*/|typeof\s+[\w.$]+\s*===?\s*['"]function['"]\s*&&\s*)*`)
	jsContentType = regexp.MustCompile(`(?i)javascript|ecmascript|jscript`)
)

// jsonpCandidate is an endpoint to try, with the callback parameter to
// set and the page that refers to it (whose policy it may get around).
type jsonpCandidate struct {
	u     *url.URL
	param string
	page  *httpx.Exchange
}

func (JSONP) Run(ctx context.Context, env *engine.Env) error {
	for _, c := range jsonpCandidates(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := testJSONP(ctx, env, c); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// jsonpCandidates are the URLs with a callback parameter that the pages
// and scripts name, and the site's JSON endpoints, at most
// maxJSONPEndpoints, one per path.
func jsonpCandidates(env *engine.Env) []jsonpCandidate {
	var out []jsonpCandidate
	seen := map[string]bool{}
	add := func(u *url.URL, param string, page *httpx.Exchange) {
		if u == nil || len(out) >= maxJSONPEndpoints || !strings.EqualFold(u.Host, env.Target.Host) ||
			(u.Scheme != "http" && u.Scheme != "https") || seen[u.Path] {
			return
		}
		seen[u.Path] = true
		out = append(out, jsonpCandidate{u: u, param: param, page: page})
	}
	fromText := func(body []byte, bases []*url.URL, page *httpx.Exchange) {
		for _, m := range callbackURL.FindAllSubmatch(body, 20) {
			raw := strings.ReplaceAll(string(m[1]), `\/`, "/")
			for _, base := range bases {
				u, err := base.Parse(raw)
				if err != nil {
					continue
				}
				for name := range u.Query() {
					if callbackParam.MatchString(name) {
						add(u, name, page)
						break
					}
				}
			}
		}
	}
	pages := facts.SortedPages(env.KB)
	// Which pages load each script: a script's relative URLs resolve
	// against the page when it builds a <script src> from them.
	loadedBy := map[string][]*httpx.Exchange{}
	scriptSrc := regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	for _, ex := range pages {
		if !strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
			continue // scripts are read below, against the pages that load them
		}
		fromText(ex.Body, []*url.URL{ex.Request.URL}, ex)
		for _, m := range scriptSrc.FindAllSubmatch(ex.Body, -1) {
			if su, err := ex.Request.URL.Parse(string(m[1])); err == nil {
				loadedBy[su.Path] = append(loadedBy[su.Path], ex)
			}
		}
	}
	for _, script := range engine.Slice(env.KB, facts.Scripts) {
		bases := []*url.URL{script.Request.URL}
		var page *httpx.Exchange
		for _, p := range loadedBy[script.Request.URL.Path] {
			bases = append(bases, p.Request.URL)
			if page == nil {
				page = p
			}
		}
		fromText(script.Body, bases, page)
	}
	for _, p := range facts.InjectionPoints(env) {
		if p.Location == inject.LocQuery && callbackParam.MatchString(p.Name) {
			add(p.URL, p.Name, nil)
		}
	}
	for _, ex := range pages {
		if ex.Request.Method == http.MethodGet && strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") {
			add(ex.Request.URL, "callback", nil)
		}
	}
	// The API requests the site's scripts made (a single-page app's data):
	// JSON, most of them.
	for _, req := range engine.Slice(env.KB, facts.APIRequests) {
		if req.Method == http.MethodGet {
			if u, err := url.Parse(req.URL); err == nil {
				add(u, "callback", nil)
			}
		}
	}
	return out
}

// sendCallback requests c's URL with its callback parameter set to v.
func sendCallback(ctx context.Context, env *engine.Env, c jsonpCandidate, v string) *httpx.Exchange {
	u := *c.u
	q := u.Query()
	q.Set(c.param, v)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	return ex
}

// startsWith reports whether the answer, after what may come before a
// callback, starts with s.
func startsWith(body []byte, s string) bool {
	rest := body[len(jsonpPreamble.Find(body)):]
	return bytes.HasPrefix(rest, []byte(s))
}

func testJSONP(ctx context.Context, env *engine.Env, c jsonpCandidate) *finding.Finding {
	name := "yw" + strings.ToLower(inject.Letters(8))
	ex := sendCallback(ctx, env, c, name)
	if ex == nil || !startsWith(ex.Body, name+"(") {
		return nil
	}
	// Browsers won't run it as a script: a type that isn't JavaScript,
	// with nosniff.
	ct := ex.Response.Header.Get("Content-Type")
	if strings.EqualFold(strings.TrimSpace(ex.Response.Header.Get("X-Content-Type-Options")), "nosniff") && !jsContentType.MatchString(ct) {
		return nil
	}
	a, b := "yw"+strings.ToLower(inject.Letters(8)), "yw"+strings.ToLower(inject.Letters(8))
	script := a + "=1;" + b + "(2)//"
	rule, shown, payload := ruleJSONPCallback, ex, name
	if arb := sendCallback(ctx, env, c, script); arb != nil && startsWith(arb.Body, script) {
		rule, shown, payload = ruleJSONPArbitrary, arb, script
	}
	ev := shown.Evidence()
	ev.Payload = c.param + "=" + payload
	ev.Highlight = payload
	ev.Data = map[string]string{"parameter": c.param, "content_type": ct}
	if c.page != nil {
		ev.Data["referred_to_by"] = c.page.Request.URL.String()
	}
	if policy := selfTrusted(env, c); policy != "" {
		ev.Data["csp"] = "the page's Content-Security-Policy (" + policy + ") trusts this endpoint's origin, so " +
			"markup injected into the page can run it as a script"
	}
	u := *c.u
	u.RawQuery = ""
	return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet, Parameter: c.param, ParameterIn: string(inject.LocQuery)},
		Evidence: ev}
}

// selfTrusted returns the script sources of the referring page's (or the
// target's) Content-Security-Policy when they trust the endpoint's origin
// ('self', or its host) without 'strict-dynamic' (which makes browsers
// ignore those), or "".
func selfTrusted(env *engine.Env, c jsonpCandidate) string {
	var page *httpx.Exchange
	if c.page != nil {
		page = c.page
	} else {
		for _, ex := range facts.SortedPages(env.KB) {
			if ex.Request.URL.Path == env.Target.Path || ex.Request.URL.Path == "/" {
				page = ex
				break
			}
		}
	}
	if page == nil {
		return ""
	}
	for _, p := range csp.ParseHeader(page.Response.Header.Get("Content-Security-Policy"), false) {
		srcs := p.ScriptSources()
		if srcs == nil {
			continue
		}
		trusted, dynamic := false, false
		for _, s := range srcs {
			switch ls := strings.ToLower(s); {
			case ls == "'strict-dynamic'":
				dynamic = true
			case ls == "'self'", strings.Contains(ls, strings.ToLower(c.u.Host)):
				trusted = true
			}
		}
		if trusted && !dynamic {
			sorted := append([]string(nil), srcs...)
			sort.Strings(sorted)
			return "script-src " + strings.Join(sorted, " ")
		}
	}
	return ""
}
