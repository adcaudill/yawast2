package discovery

import (
	"context"
	"net/http"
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
		Tags:          []string{"discovery", "injection"},
		Observes:      []string{"injection.inputs"},
	}
}

type input struct {
	loc        inject.Location
	name, path string // path: the cookie's scope
	value      string // the cookie's value, as set
}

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
	cands := candidates(pages)
	var found []string
	for _, in := range cands {
		n := 0
		for _, page := range pages {
			if n == maxInputPages {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if in.loc == inject.LocCookie && in.path != "" && !strings.HasPrefix(page.Request.URL.Path, in.path) {
				continue
			}
			n++
			p := inject.Point{Method: http.MethodGet, URL: page.Request.URL, Location: in.loc, Name: in.name, Value: in.value,
				Source: "input@" + page.Request.URL.String()}
			if reads(ctx, env, p) {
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

// reads reports whether the page's response depends on the input: sent
// twice with the usual value (to learn what changes anyway), and once with
// a random one, which must differ.
func reads(ctx context.Context, env *engine.Env, p inject.Point) bool {
	get := func(val string) *httpx.Exchange {
		req, err := p.Build(ctx, val, inject.Replace)
		if err != nil {
			return nil
		}
		if p.Location == inject.LocHeader && val == "" {
			req.Header.Del(p.Name) // the usual request: without the header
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
	c := get(marker)
	return c != nil && !cmp.Same(c, a) // shown or used: either way, read
}
