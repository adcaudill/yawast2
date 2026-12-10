package discovery

import (
	"context"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Inputs{}) }

// maxInputPages bounds the pages each candidate input is tried on.
const maxInputPages = 25

// commonHeaders are request headers applications often read (logging,
// geolocation, language, analytics): candidates on every site.
var commonHeaders = []string{"X-Forwarded-For", "Referer", "User-Agent", "Accept-Language"}

// varyIgnored are Vary values that don't name application input.
var varyIgnored = map[string]bool{"accept-encoding": true, "origin": true, "accept": true, "cookie": true,
	"authorization": true, "*": true, "rsc": true, "next-router-state-tree": true, "next-router-prefetch": true,
	"access-control-request-method": true, "access-control-request-headers": true}

// sessionLike are cookies not to change: the session, sign-in, and
// anti-forgery tokens (changing them signs the scan out, or is rejected).
var sessionLike = regexp.MustCompile(`(?i)sess|^sid$|_sid$|auth|token|jwt|login|remember|identity|csrf|xsrf|^__(host|secure)-|bigipserver|^_ga|^_gid|^_fb`)

// Inputs makes cookies and request headers injection points where the
// application reads them. Candidates: the cookies the site sets (not the
// session's or tokens), headers its responses say they vary on (Vary), and
// headers applications commonly read (X-Forwarded-For, Referer, User-Agent,
// Accept-Language). Each candidate is set to a random value on the collected
// pages it applies to; a page whose response changes reads it, and becomes
// an injection point for it. Inputs an application reads without showing
// (a header only logged) aren't found this way.
type Inputs struct{}

func (Inputs) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.inputs",
		Name: "Cookie and header inputs",
		Description: "Finds the pages that read the site's cookies, headers named in Vary, and common headers " +
			"(X-Forwarded-For, Referer, User-Agent, Accept-Language), by setting each to a random value, and makes " +
			"them injection points.",
		// Analysis: after the crawl and rendering, before the injection checks.
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		After:         []string{"discovery.render"}, // its routes, forms, and API requests
		Tags:          []string{"discovery", "injection"},
		Observes:      []string{"injection.inputs"},
	}
}

type input struct {
	loc        inject.Location
	name, path string // path: the cookie's scope
	value      string // the cookie's value, as set
	// guessed: a parameter name tried as a cookie, which the site hasn't
	// set; the usual request goes without it. form is the path of the form
	// that takes it.
	guessed bool
	form    string
}

// maxGuessedCookies bounds the parameter names tried as cookies, and
// maxGuessPages the pages each is tried on.
const (
	maxGuessedCookies = 20
	maxGuessPages     = 5
)

func (Inputs) Run(ctx context.Context, env *engine.Env) error {
	var pages []*httpx.Exchange
	for _, ex := range facts.SortedPages(env.KB) {
		ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
		if ex.Request.Method == http.MethodGet && ex.Response.StatusCode < 400 && facts.UnderTarget(env, ex.Request.URL) &&
			(strings.Contains(ct, "html") || strings.Contains(ct, "json")) {
			pages = append(pages, ex)
		}
	}
	if len(pages) == 0 {
		return nil
	}
	cands := append(candidates(pages), guessedCookies(env, pages)...)
	var found []string
	for _, in := range cands {
		n, limit := 0, maxInputPages
		if in.guessed {
			limit = maxGuessPages
		}
		for _, page := range pages {
			if n == limit {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if in.loc == inject.LocCookie && in.path != "" && !strings.HasPrefix(page.Request.URL.Path, in.path) {
				continue
			}
			if in.guessed && (path.Dir(page.Request.URL.Path+"x") != in.path || page.Request.URL.Path == in.form) {
				continue // only the pages beside the form that takes the name
			}
			n++
			p := inject.Point{Method: http.MethodGet, URL: page.Request.URL, Location: in.loc, Name: in.name, Value: in.value,
				Source: "input@" + page.Request.URL.String()}
			if reads(ctx, env, p, in.guessed) {
				facts.AddPoints(env, p)
				found = append(found, string(in.loc)+" "+in.name+" @ "+page.Request.URL.Path)
			}
		}
	}
	if len(found) > 0 {
		sort.Strings(found)
		env.Observe(finding.Observation{Kind: "injection.inputs", Subject: env.Target.String(), Items: found,
			Data: map[string]string{"source": "pages whose response changes with the cookie or header"}})
	}
	return nil
}

// candidates are the cookies the pages set and the headers they vary on,
// with the common headers.
func candidates(pages []*httpx.Exchange) []input {
	var out []input
	seen := map[string]bool{}
	add := func(in input) {
		k := string(in.loc) + "|" + strings.ToLower(in.name)
		if !seen[k] {
			seen[k] = true
			out = append(out, in)
		}
	}
	for _, ex := range pages {
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(raw)
			if err != nil || sessionLike.MatchString(c.Name) || len(c.Value) > 64 {
				continue
			}
			add(input{loc: inject.LocCookie, name: c.Name, path: c.Path, value: c.Value})
		}
		for _, v := range ex.Response.Header.Values("Vary") {
			for _, h := range strings.Split(v, ",") {
				h = strings.TrimSpace(h)
				if h != "" && !varyIgnored[strings.ToLower(h)] {
					add(input{loc: inject.LocHeader, name: http.CanonicalHeaderKey(h)})
				}
			}
		}
	}
	for _, h := range commonHeaders {
		add(input{loc: inject.LocHeader, name: h})
	}
	return out
}

// guessedCookies are the names of the fields of the site's POST forms,
// tried as cookies on the other pages in the same directory: a value one
// form stores in a cookie that the page beside it reads (DVWA's blind SQL
// injection, high level: cookie-input.php sets id, the page beside it
// reads it). Names the site already sets as cookies, and session-like
// ones, aren't guessed.
func guessedCookies(env *engine.Env, pages []*httpx.Exchange) []input {
	set := map[string]bool{}
	for _, ex := range pages {
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			if c, err := http.ParseSetCookie(raw); err == nil {
				set[strings.ToLower(c.Name)] = true
			}
		}
	}
	var out []input
	seen := map[string]bool{}
	for _, p := range facts.InjectionPoints(env) {
		if p.Location != inject.LocForm || p.Method != http.MethodPost {
			continue
		}
		dir := path.Dir(p.URL.Path + "x")
		k := strings.ToLower(p.Name) + "|" + dir
		if seen[k] || set[strings.ToLower(p.Name)] || !cookieName.MatchString(p.Name) || sessionLike.MatchString(p.Name) {
			continue
		}
		seen[k] = true
		// The parameter's value, as the site's form has it, so injection
		// tests start from a value that works (id=1).
		out = append(out, input{loc: inject.LocCookie, name: p.Name, path: dir, value: p.Value, guessed: true, form: p.URL.Path})
	}
	// Forms in a directory of their own first: the pages beside them are
	// few, and part of the same feature (the root's are everything).
	sort.SliceStable(out, func(i, j int) bool {
		return strings.Count(out[i].path, "/") > strings.Count(out[j].path, "/")
	})
	return out[:min(len(out), maxGuessedCookies)]
}

// cookieName is a name a cookie can have, and a parameter's plausibly is:
// short, no brackets (user[name]) or submit buttons' capitals.
var cookieName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,23}$`)

// reads reports whether the page's response depends on the input: sent
// twice with the usual value (to learn what changes anyway), and once with
// a random one, which must differ.
func reads(ctx context.Context, env *engine.Env, p inject.Point, guessed bool) bool {
	usual := true
	get := func(val string) *httpx.Exchange {
		req, err := p.Build(ctx, val, inject.Replace)
		if err != nil {
			return nil
		}
		if p.Location == inject.LocHeader && val == "" {
			req.Header.Del(p.Name) // the usual request: without the header
		}
		if guessed && usual {
			req.Header.Del("Cookie") // the usual request: without it (the client adds the session's)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	a, b := get(p.Value), get(p.Value)
	if a == nil || b == nil {
		return false
	}
	cmp := inject.NewComparer(a, b)
	if !cmp.Same(a, b) {
		return false // the page changes by itself
	}
	marker := "yw" + strings.ToLower(inject.Letters(8))
	usual = false
	c := get(marker)
	return c != nil && !cmp.Same(c, a) // shown or used: either way, read
}
