// Package dom detects DOM-based XSS and open redirects: by static taint
// analysis of the site's JavaScript, and (opt-in) in a headless browser.
package dom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/domtaint"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/retire"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Static{}) }

const (
	ruleXSSFlow       = "inject.xss.dom.flow"
	ruleRedirectFlow  = "inject.redirect.dom.flow"
	ruleCookieFlow    = "inject.dom.cookie.flow"
	ruleStorageFlow   = "inject.dom.storage.flow"
	ruleWebSocketFlow = "inject.dom.websocket-url.flow"
	ruleDomainFlow    = "inject.dom.document-domain.flow"
	ruleClobbering    = "inject.dom.clobbering"
)

// flowRules maps flow kinds to their rules.
var flowRules = map[string]string{
	domtaint.KindXSS: ruleXSSFlow, domtaint.KindRedirect: ruleRedirectFlow, domtaint.KindCookie: ruleCookieFlow,
	domtaint.KindStorage: ruleStorageFlow, domtaint.KindWebSocket: ruleWebSocketFlow, domtaint.KindDomain: ruleDomainFlow,
	domtaint.KindClobber: ruleClobbering,
}

// Limits on what the static analysis reads.
const (
	maxScriptFetches = 50
	maxScriptBytes   = 4 << 20
)

// Static analyzes the JavaScript of crawled pages (inline scripts, and
// same-origin script files that are not known libraries) for values read
// from the URL that reach an HTML, script, or navigation sink (see
// internal/domtaint). Findings are leads, reported with tentative
// confidence; the browser check confirms them.
type Static struct{}

func (Static) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.dom.static",
		Name: "DOM-based XSS and open redirect (static analysis)",
		Description: "Tracks URL-derived values (location.hash, location.search, document.referrer, ...), and web " +
			"messages whose handler doesn't check the sender, through the site's JavaScript to sinks such as innerHTML, " +
			"document.write, eval, location, document.cookie, Web Storage, a WebSocket's URL, and document.domain.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"injection", "xss", "javascript"},
		Rules: []string{ruleXSSFlow, ruleRedirectFlow, ruleCookieFlow, ruleStorageFlow, ruleWebSocketFlow,
			ruleDomainFlow, ruleClobbering},
	}
}

type flowReport struct {
	flow   domtaint.Flow
	where  string // page URL (inline script) or script URL
	inline bool
	pages  int
}

func isHTML(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ex.Response.StatusCode == 200 && (ct == "" || strings.Contains(ct, "html"))
}

func isScript(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ex.Response.StatusCode == 200 && (strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript"))
}

func (Static) Run(ctx context.Context, env *engine.Env) error {
	repo := env.Settings.Retire
	if repo == nil {
		var err error
		if repo, err = retire.Embedded(); err != nil {
			return err
		}
	}
	var order []string
	reports := map[string]*flowReport{}
	// Flows are keyed by the script that contains them, so an inline script
	// repeated on every page (a shared layout) is reported once, while
	// different scripts with the same sink expression are not merged.
	record := func(flows []domtaint.Flow, src, where string, inline bool) {
		sum := sha256.Sum256([]byte(src))
		for _, f := range flows {
			k := hex.EncodeToString(sum[:8]) + "|" + f.Kind + "|" + f.Sink + "|" + f.Source + "|" + f.Code
			if r, ok := reports[k]; ok {
				r.pages++ // the same inline script on several pages (a shared layout)
				continue
			}
			reports[k] = &flowReport{flow: f, where: where, inline: inline, pages: 1}
			order = append(order, k)
		}
	}

	pages := facts.SortedPages(env.KB)
	fetched := map[string]*httpx.Exchange{}
	for _, ex := range pages {
		if isScript(ex) {
			fetched[ex.Request.URL.String()] = ex
		}
	}
	seen := map[string]bool{}
	var scripts []*url.URL
	for _, ex := range pages {
		if !isHTML(ex) {
			continue
		}
		for _, src := range htmlx.InlineScripts(ex.Body) {
			record(domtaint.Analyze(src), src, ex.Request.URL.String(), true)
		}
		for _, r := range htmlx.Resources(ex.Request.URL, ex.Body) {
			if r.Tag != "script" || !strings.EqualFold(r.URL.Host, env.Target.Host) || seen[r.URL.String()] {
				continue
			}
			seen[r.URL.String()] = true
			scripts = append(scripts, r.URL)
		}
	}

	fetches := 0
	for _, u := range scripts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(repo.ScanURL(u.String())) > 0 {
			continue // a known library, by URL
		}
		ex := fetched[u.String()]
		if ex == nil {
			if fetches >= maxScriptFetches {
				env.Note("DOM analysis read " + strconv.Itoa(maxScriptFetches) + " same-origin scripts; others were skipped")
				break
			}
			fetches++
			var err error
			if ex, err = env.HTTP.Get(ctx, u.String()); err != nil || ex.Response.StatusCode != 200 {
				continue
			}
		}
		if ex.Truncated || len(ex.Body) > maxScriptBytes || len(repo.ScanContent(ex.Body)) > 0 {
			continue // incomplete, or a known library by content
		}
		record(domtaint.Analyze(string(ex.Body)), string(ex.Body), u.String(), false)
	}

	for _, k := range order {
		r := reports[k]
		rule := flowRules[r.flow.Kind]
		data := map[string]string{"source": r.flow.Source, "sink": r.flow.Sink}
		if r.inline {
			data["script"] = "inline"
			if r.pages > 1 {
				data["pages"] = strconv.Itoa(r.pages)
			}
		} else {
			data["script"] = r.where
		}
		env.Emit(finding.Finding{
			RuleID:     rule,
			Confidence: finding.ConfidenceTentative,
			Location:   finding.Location{URL: r.where},
			Key:        r.flow.Sink + " <- " + r.flow.Source,
			Evidence:   finding.Evidence{Highlight: r.flow.Code, Data: data},
		})
	}
	return nil
}
