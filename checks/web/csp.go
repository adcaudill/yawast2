package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/csp"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CSP{}) }

const (
	ruleCSPMissing       = "http.headers.csp.missing"
	ruleCSPReportOnly    = "http.csp.report-only"
	ruleCSPNoScript      = "http.csp.no-script-restriction"
	ruleCSPUnsafeInline  = "http.csp.unsafe-inline"
	ruleCSPWildcard      = "http.csp.wildcard"         //nolint:gosec // a rule ID, not a credential
	ruleCSPBypass        = "http.csp.allowlist-bypass" //nolint:gosec // a rule ID, not a credential
	ruleCSPUnsafeEval    = "http.csp.unsafe-eval"
	ruleCSPObjectSrc     = "http.csp.object-src"
	ruleCSPBaseURI       = "http.csp.base-uri"
	ruleCSPNonce         = "http.csp.nonce"
	ruleCSPSyntax        = "http.csp.syntax"
	ruleCSPDeprecated    = "http.csp.deprecated"
	ruleCSPNoReporting   = "http.csp.no-reporting"
	minNonceLength       = 8 // base64 characters (48 bits), as Google's CSP Evaluator
	cspObservationKind   = "http.csp"
	cspReportOnlyHeader  = "Content-Security-Policy-Report-Only"
	cspHeader            = "Content-Security-Policy"
	cspNonceMask         = "'nonce-…'"
	cspMaxObservedPolicy = 600
)

// CSP parses the Content-Security-Policy of every collected HTML page
// (headers, report-only headers, and <meta> elements) and evaluates how well
// each distinct policy protects against script injection: inline script,
// eval, wildcard and scheme sources, allowlisted hosts with known bypasses
// (AngularJS, JSONP, user-content hosts), plugins, base-uri, syntax mistakes
// that change a policy's meaning, and deprecated directives. Pages with the
// same policy (nonces aside) are reported once. When a policy uses nonces,
// the page is requested again to check that the nonce changes.
type CSP struct{}

func (CSP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.csp",
		Name: "Content-Security-Policy",
		Description: "Parses each page's Content-Security-Policy and evaluates it: inline script, eval, wildcards, " +
			"bypassable allowlisted hosts, plugins, base-uri, nonce reuse, and syntax mistakes.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"headers", "csp"},
		Rules: []string{ruleCSPMissing, ruleCSPReportOnly, ruleCSPNoReporting, ruleCSPNoScript, ruleCSPUnsafeInline, ruleCSPWildcard, ruleCSPBypass,
			ruleCSPUnsafeEval, ruleCSPObjectSrc, ruleCSPBaseURI, ruleCSPNonce, ruleCSPSyntax, ruleCSPDeprecated},
		Observes: []string{cspObservationKind},
	}
}

// pagePolicies are the policies one response delivers.
type pagePolicies struct {
	ex         *httpx.Exchange
	enforced   []*csp.Policy
	reportOnly []*csp.Policy
}

func policiesOf(ex *httpx.Exchange) pagePolicies {
	pp := pagePolicies{ex: ex}
	for _, v := range ex.Response.Header.Values(cspHeader) {
		pp.enforced = append(pp.enforced, csp.ParseHeader(v, false)...)
	}
	for _, v := range htmlx.MetaCSP(ex.Body) {
		pp.enforced = append(pp.enforced, csp.ParseMeta(v))
	}
	for _, v := range ex.Response.Header.Values(cspReportOnlyHeader) {
		pp.reportOnly = append(pp.reportOnly, csp.ParseHeader(v, true)...)
	}
	return pp
}

var nonceRe = regexp.MustCompile(`(?i)'nonce-[^']*'`)

// signature identifies a page's policies with nonces masked, so pages
// differing only in their per-response nonces group together.
func (pp pagePolicies) signature() string {
	var parts []string
	for _, p := range pp.enforced {
		prefix := "header:"
		if p.Meta {
			prefix = "meta:"
		}
		parts = append(parts, prefix+nonceRe.ReplaceAllString(p.Raw, cspNonceMask))
	}
	for _, p := range pp.reportOnly {
		parts = append(parts, "report-only:"+nonceRe.ReplaceAllString(p.Raw, cspNonceMask))
	}
	return strings.Join(parts, "\n")
}

func (CSP) Run(ctx context.Context, env *engine.Env) error {
	var htmlPages []*httpx.Exchange
	for _, ex := range facts.SortedPages(env.KB) {
		if isHTML(ex) && ex.Response.StatusCode < 300 {
			htmlPages = append(htmlPages, ex)
		}
	}
	if len(htmlPages) == 0 {
		return nil
	}

	// Site level, on the first HTML page (as for the other security
	// headers): missing, or only report-only.
	first := policiesOf(htmlPages[0])
	if len(first.enforced) == 0 {
		if len(first.reportOnly) > 0 {
			emitHeader(env, first.ex, ruleCSPReportOnly, "", cspReportOnlyHeader+": "+first.reportOnly[0].Raw, nil)
		} else {
			emitHeader(env, first.ex, ruleCSPMissing, "", "", nil)
		}
	} else if !reports(first) {
		emitHeader(env, first.ex, ruleCSPNoReporting, "", "Content-Security-Policy: "+first.enforced[0].Raw, nil)
	}

	// Each distinct policy set, on the first page that sends it.
	type group struct {
		pp    pagePolicies
		pages int
	}
	var order []string
	groups := map[string]*group{}
	for _, ex := range htmlPages {
		pp := policiesOf(ex)
		if len(pp.enforced) == 0 && len(pp.reportOnly) == 0 {
			continue
		}
		sig := pp.signature()
		if g, ok := groups[sig]; ok {
			g.pages++
			continue
		}
		groups[sig] = &group{pp: pp, pages: 1}
		order = append(order, sig)
	}
	nonceChecked := false
	found := &issues{byKey: map[string]*issue{}}
	for i, sig := range order {
		g := groups[sig]
		if i < maxCSPObservations {
			observe(env, g.pp, g.pages)
		} else if i == maxCSPObservations {
			env.Note(strconv.Itoa(len(order)) + " distinct Content-Security-Policies; the first " +
				strconv.Itoa(maxCSPObservations) + " are recorded as observations")
		}
		if len(g.pp.enforced) > 0 {
			evaluate(found, g.pp, g.pages)
			if !nonceChecked && slices.ContainsFunc(g.pp.enforced, func(p *csp.Policy) bool { return !p.Meta && len(p.Nonces()) > 0 }) {
				nonceChecked = true
				checkNonces(ctx, env, found, g.pp)
			}
		}
		syntax(found, g.pp, g.pages)
	}
	found.emit(env)
	return nil
}

// issue is one weakness, reported once per site however many policies and
// pages have it.
type issue struct {
	ex        *httpx.Exchange
	rule      string
	detail    string // what distinguishes this weakness (sources, hosts, problems)
	highlight string
	data      map[string]string
	pages     int
}

type issues struct {
	order []string
	byKey map[string]*issue
}

func (is *issues) add(ex *httpx.Exchange, rule, detail, highlight string, data map[string]string, pages int) {
	k := rule + "|" + detail
	if i, ok := is.byKey[k]; ok {
		i.pages += pages
		return
	}
	is.byKey[k] = &issue{ex: ex, rule: rule, detail: detail, highlight: highlight, data: data, pages: pages}
	is.order = append(is.order, k)
}

func (is *issues) emit(env *engine.Env) {
	for _, k := range is.order {
		i := is.byKey[k]
		if i.data == nil {
			i.data = map[string]string{}
		}
		i.data["pages"] = strconv.Itoa(i.pages)
		key := ""
		if i.detail != "" {
			key = policyKey(i.detail)
		}
		emitHeader(env, i.ex, i.rule, key, i.highlight, i.data)
	}
}

// maxCSPObservations bounds the distinct policies recorded.
const maxCSPObservations = 10

func policyKey(sig string) string {
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:6])
}

func observe(env *engine.Env, pp pagePolicies, pages int) {
	best := csp.ClassNone
	rank := map[csp.Class]int{csp.ClassNone: 0, csp.ClassWeak: 1, csp.ClassAllowlist: 2, csp.ClassStrict: 3}
	var items []string
	for _, p := range pp.enforced {
		// Every policy applies: the strongest one bounds what scripts run.
		if c := p.Classify(); rank[c] > rank[best] {
			best = c
		}
		src := "header"
		if p.Meta {
			src = "meta"
		}
		items = append(items, src+": "+clip(nonceRe.ReplaceAllString(p.Raw, cspNonceMask)))
	}
	for _, p := range pp.reportOnly {
		items = append(items, "report-only: "+clip(nonceRe.ReplaceAllString(p.Raw, cspNonceMask)))
	}
	value := string(best)
	if len(pp.enforced) == 0 {
		value = "report-only"
	}
	env.Observe(finding.Observation{Kind: cspObservationKind, Subject: pp.ex.Request.URL.String(), Value: value, Items: items,
		Data: map[string]string{"pages": strconv.Itoa(pages)}})
}

func clip(s string) string {
	if len(s) > cspMaxObservedPolicy {
		return s[:cspMaxObservedPolicy] + "…"
	}
	return s
}

// all reports whether f holds for every enforced policy: a weakness that
// one policy blocks is blocked, since every policy applies.
func all(ps []*csp.Policy, f func(*csp.Policy) bool) bool {
	for _, p := range ps {
		if !f(p) {
			return false
		}
	}
	return len(ps) > 0
}

func evaluate(found *issues, pp pagePolicies, pages int) {
	ps := pp.enforced
	policy := clip(ps[0].Raw)
	data := func(extra map[string]string) map[string]string {
		d := map[string]string{"policy": policy}
		for k, v := range extra {
			d[k] = v
		}
		return d
	}
	if all(ps, func(p *csp.Policy) bool { return !p.RestrictsScripts() }) {
		found.add(pp.ex, ruleCSPNoScript, "", "", data(nil), pages)
		return // the script weaknesses below all follow from this
	}
	if all(ps, (*csp.Policy).AllowsInline) {
		found.add(pp.ex, ruleCSPUnsafeInline, "", "'unsafe-inline'", data(nil), pages)
	}
	if all(ps, func(p *csp.Policy) bool { return !p.RestrictsScripts() || len(p.WildcardSources()) > 0 }) {
		var w []string
		for _, p := range ps {
			w = append(w, p.WildcardSources()...)
		}
		slices.Sort(w)
		w = slices.Compact(w)
		found.add(pp.ex, ruleCSPWildcard, strings.Join(w, " "), strings.Join(w, " "), data(map[string]string{"sources": strings.Join(w, " ")}), pages)
	}
	if all(ps, func(p *csp.Policy) bool { return !p.RestrictsScripts() || len(p.Bypasses()) > 0 }) {
		var list []string
		for _, p := range ps {
			for _, b := range p.Bypasses() {
				list = append(list, b.Source+" ("+b.Host+": "+b.Reason+")")
			}
		}
		found.add(pp.ex, ruleCSPBypass, strings.Join(list, "; "), "", data(map[string]string{"bypasses": strings.Join(list, "; ")}), pages)
	}
	if all(ps, (*csp.Policy).AllowsEval) {
		found.add(pp.ex, ruleCSPUnsafeEval, "", "'unsafe-eval'", data(nil), pages)
	}
	if all(ps, (*csp.Policy).ObjectUnrestricted) {
		found.add(pp.ex, ruleCSPObjectSrc, "", "", data(nil), pages)
	}
	// <base href> injection redirects relative script URLs, which nonces
	// and hashes do not cover: nonce-based policies need base-uri.
	if slices.ContainsFunc(ps, (*csp.Policy).NonceBased) && !slices.ContainsFunc(ps, func(p *csp.Policy) bool { return p.Get("base-uri") != nil }) {
		found.add(pp.ex, ruleCSPBaseURI, "", "", data(nil), pages)
	}
	for _, p := range ps {
		for _, n := range p.Nonces() {
			if len(n) < minNonceLength {
				found.add(pp.ex, ruleCSPNonce, "short", "'nonce-"+n+"'", data(map[string]string{"problem": "nonce shorter than " +
					strconv.Itoa(minNonceLength) + " characters, too short to be unguessable"}), pages)
				return
			}
		}
	}
}

// checkNonces requests the page again: a nonce that does not change between
// responses (often a page cached with its nonce) can be copied into
// injected script.
func checkNonces(ctx context.Context, env *engine.Env, found *issues, pp pagePolicies) {
	var before []string
	for _, p := range pp.enforced {
		if !p.Meta {
			before = append(before, p.Nonces()...)
		}
	}
	ex, err := env.HTTP.Get(ctx, pp.ex.Request.URL.String())
	if err != nil || ex.Response.StatusCode >= 300 {
		return
	}
	var reused []string
	for _, p := range policiesOf(ex).enforced {
		for _, n := range p.Nonces() {
			if slices.Contains(before, n) {
				reused = append(reused, n)
			}
		}
	}
	if len(reused) > 0 {
		found.add(ex, ruleCSPNonce, "reused", "'nonce-"+reused[0]+"'", map[string]string{
			"problem": "the same nonce in two responses", "policy": clip(pp.enforced[0].Raw)}, 1)
	}
}

func syntax(found *issues, pp pagePolicies, pages int) {
	var problems, deprecated []string
	for _, p := range append(slices.Clone(pp.enforced), pp.reportOnly...) {
		for _, pr := range p.Problems {
			if !slices.Contains(problems, pr) {
				problems = append(problems, pr)
			}
		}
		for _, d := range p.Deprecated {
			if !slices.Contains(deprecated, d) {
				deprecated = append(deprecated, d)
			}
		}
	}
	policy := ""
	if len(pp.enforced) > 0 {
		policy = clip(pp.enforced[0].Raw)
	} else if len(pp.reportOnly) > 0 {
		policy = clip(pp.reportOnly[0].Raw)
	}
	if len(problems) > 0 {
		found.add(pp.ex, ruleCSPSyntax, strings.Join(problems, "; "), "", map[string]string{"problems": strings.Join(problems, "; "), "policy": policy}, pages)
	}
	if len(deprecated) > 0 {
		found.add(pp.ex, ruleCSPDeprecated, strings.Join(deprecated, "; "), "", map[string]string{"directives": strings.Join(deprecated, "; "), "policy": policy}, pages)
	}
}

// reports says whether a page's policies (from headers: a meta policy's
// report-uri is ignored) say where to report violations.
func reports(pp pagePolicies) bool {
	for _, p := range append(slices.Clone(pp.enforced), pp.reportOnly...) {
		if !p.Meta && (p.Get("report-uri") != nil || p.Get("report-to") != nil) {
			return true
		}
	}
	return false
}
