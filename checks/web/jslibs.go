package web

import (
	"context"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/retire"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JSLibraries{}) }

const (
	ruleJSHigh   = "js.vulnerable.high"
	ruleJSMedium = "js.vulnerable.medium"
	ruleJSLow    = "js.vulnerable.low"
)

// maxScriptFetches bounds how many same-origin scripts are downloaded.
const maxScriptFetches = 100

// JSLibraries identifies JavaScript libraries and versions with the
// Retire.js repository and reports those with known vulnerabilities.
//
// Every script referenced by a crawled page is checked by URL and filename.
// Same-origin scripts are also checked by content (and hash); they are
// fetched if the crawl did not already, as a browser would. Third-party
// scripts (e.g. on CDNs) are never fetched: the scan stays within the target.
// The same-origin scripts are shared (facts.Scripts) with later phases.
type JSLibraries struct{}

func (JSLibraries) Meta() engine.Meta {
	return engine.Meta{
		ID:   "js.libraries",
		Name: "Vulnerable JavaScript libraries",
		Description: "Identifies JavaScript libraries by URL, filename, content, and hash (Retire.js data) and " +
			"reports versions with known vulnerabilities.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"javascript", "software"},
		Rules:         []string{ruleJSHigh, ruleJSMedium, ruleJSLow},
		Observes:      []string{"technology", "third-party.scripts"},
	}
}

type script struct {
	url  *url.URL
	page *httpx.Exchange // a page that references it
	ex   *httpx.Exchange // the script response, if available
}

func isScript(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") ||
		(ct == "" && strings.HasSuffix(strings.ToLower(ex.Request.URL.Path), ".js"))
}

func scriptKey(u *url.URL) string {
	c := *u
	c.Fragment, c.RawFragment = "", ""
	return c.String()
}

func (JSLibraries) Run(ctx context.Context, env *engine.Env) error {
	repo := env.Settings.Retire
	if repo == nil {
		var err error
		if repo, err = retire.Embedded(); err != nil {
			return err
		}
	}
	env.UseData(repo.Source)
	if len(repo.Skipped) > 0 {
		env.Log.Debug("retire.js patterns not supported by RE2", "count", len(repo.Skipped))
	}

	// Collect scripts: referenced by HTML pages, or fetched directly by the crawl.
	var scripts []*script
	byKey := map[string]*script{}
	add := func(u *url.URL, page, ex *httpx.Exchange) {
		k := scriptKey(u)
		if s, ok := byKey[k]; ok {
			if s.ex == nil {
				s.ex = ex
			}
			return
		}
		s := &script{url: u, page: page, ex: ex}
		byKey[k] = s
		scripts = append(scripts, s)
	}
	all := pages(env)
	for _, ex := range all {
		if isScript(ex) && ex.Response.StatusCode == 200 {
			add(ex.Request.URL, nil, ex)
		}
	}
	for _, ex := range all {
		if !isHTML(ex) {
			continue
		}
		for _, r := range htmlx.Resources(ex.Request.URL, ex.Body) {
			if r.Tag == "script" {
				add(r.URL, ex, nil)
			}
		}
	}

	type report struct {
		d      retire.Detection
		script *script
	}
	var order []string
	reports := map[string]*report{}
	record := func(s *script, ds []retire.Detection) {
		for _, d := range ds {
			k := d.Component + "@" + d.Version
			if r, ok := reports[k]; ok {
				// Prefer content-based evidence over URL-based.
				if r.d.Method == "uri" || r.d.Method == "filename" {
					if d.Method != "uri" && d.Method != "filename" {
						reports[k] = &report{d: d, script: s}
					}
				}
				continue
			}
			reports[k] = &report{d: d, script: s}
			order = append(order, k)
		}
	}

	fetches := 0
	var sameOriginScripts []*httpx.Exchange
	defer func() { engine.Append(env.KB, facts.Scripts, sameOriginScripts...) }()
	for _, s := range scripts {
		if err := ctx.Err(); err != nil {
			return err
		}
		record(s, repo.ScanURL(s.url.String()))
		sameOrigin := strings.EqualFold(s.url.Scheme, env.Target.Scheme) && strings.EqualFold(s.url.Host, env.Target.Host)
		if s.ex == nil && sameOrigin && fetches < maxScriptFetches {
			fetches++
			if ex, err := env.HTTP.Get(ctx, s.url.String()); err == nil && ex.Response.StatusCode == 200 {
				s.ex = ex
			}
		}
		if s.ex != nil && sameOrigin {
			sameOriginScripts = append(sameOriginScripts, s.ex)
		}
		switch {
		case s.ex != nil && s.ex.Truncated:
			// A bundle too large to read whole: libraries' banners are at
			// the start of their code, which is in what was read.
			record(s, repo.ScanPrefix(s.ex.Body))
		case s.ex != nil:
			record(s, repo.ScanContent(s.ex.Body))
		}
	}

	for _, k := range order {
		r := reports[k]
		status := "no known vulnerabilities"
		if len(r.d.Vulns) > 0 {
			status = "vulnerable"
		}
		env.Observe(finding.Observation{Kind: "technology", Subject: r.d.Component, Value: r.d.Version,
			Data: map[string]string{"category": "library", "source": "retire.js (" + r.d.Method + ")",
				"url": r.script.url.String(), "status": status}})
		if len(r.d.Vulns) == 0 {
			continue
		}
		emitJSLibrary(env, r.script, r.d)
	}

	// Third-party scripts: code the site runs but does not control.
	var external []string
	origins := map[string]bool{}
	for _, s := range scripts {
		if strings.EqualFold(s.url.Scheme, env.Target.Scheme) && strings.EqualFold(s.url.Host, env.Target.Host) {
			continue
		}
		external = append(external, scriptKey(s.url))
		origins[strings.ToLower(s.url.Scheme+"://"+s.url.Host)] = true
	}
	if len(external) > 0 {
		sort.Strings(external)
		names := make([]string, 0, len(origins))
		for o := range origins {
			names = append(names, o)
		}
		sort.Strings(names)
		env.Observe(finding.Observation{Kind: "third-party.scripts", Subject: env.Target.String(), Items: external,
			Data: map[string]string{"origins": strings.Join(names, ", ")}})
	}
	return nil
}

func emitJSLibrary(env *engine.Env, s *script, d retire.Detection) {
	rule := ruleJSLow
	switch d.MaxSeverity() {
	case "critical", "high":
		rule = ruleJSHigh
	case "medium":
		rule = ruleJSMedium
	}

	var ids, summaries []string
	fixed := ""
	for _, v := range d.Vulns {
		for _, id := range v.IDs() {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if sum := v.Summary(); sum != "" && len(summaries) < 5 && !slices.Contains(summaries, sum) {
			summaries = append(summaries, sum)
		}
		if v.Below != "" && v.Below != "999.0.0" && (fixed == "" || retire.IsAtOrAbove(v.Below, fixed)) {
			fixed = v.Below
		}
	}
	// Prefer CVEs, then other identifiers.
	slices.SortStableFunc(ids, func(a, b string) int {
		ac, bc := strings.HasPrefix(a, "CVE-"), strings.HasPrefix(b, "CVE-")
		switch {
		case ac && !bc:
			return -1
		case bc && !ac:
			return 1
		}
		return 0
	})

	ex := s.ex
	if ex == nil {
		ex = s.page
	}
	ev := ex.Evidence()
	ev.Highlight = d.Component + " " + d.Version
	ev.Data = map[string]string{
		"library": d.Component, "version": d.Version, "detection": d.Method,
		"script":          s.url.String(),
		"vulnerabilities": strconv.Itoa(len(d.Vulns)),
		"identifiers":     strings.Join(ids, ", "),
		"summary":         strings.Join(summaries, " | "),
	}
	if fixed != "" {
		ev.Data["fixed_in"] = fixed
	}
	if s.page != nil {
		ev.Data["referenced_by"] = s.page.Request.URL.String()
	}
	conf := finding.ConfidenceFirm
	if d.Method == "uri" || d.Method == "filename" {
		conf = finding.ConfidenceTentative // inferred from the URL, not the file
	}
	env.Emit(finding.Finding{
		RuleID:     rule,
		Title:      "Vulnerable JavaScript Library: " + d.Component + " " + d.Version,
		Confidence: conf,
		Location:   finding.Location{URL: s.url.String(), Method: "GET"},
		Key:        d.Component + "@" + d.Version,
		Evidence:   ev,
	})
}
