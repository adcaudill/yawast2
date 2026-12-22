// Package csti tests for client-side template injection: input reflected
// raw into a page whose AngularJS or Vue templates the browser compiles, so
// {{ }} in the input runs as a template expression.
package csti

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.csti"

// maxPoints bounds the points tested.
const maxPoints = 40

// Check finds client-side template injection. On pages that load AngularJS
// or Vue, it sends each GET parameter a marker followed by an expression
// multiplying two random numbers, {{a*b}}. When the response reflects it
// raw (HTML encoding leaves braces alone), the page is loaded in the
// headless browser: the finding needs the rendered page to show the marker
// followed by the product, and not the expression. Arithmetic is all that
// runs. Without a browser, raw reflections are noted, not reported.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.csti",
		Name: "Client-side template injection",
		Description: "On pages that use AngularJS or Vue, sends GET parameters a template expression ({{a*b}}) and, " +
			"when it's reflected raw, loads the page in a browser to see whether the framework evaluates it.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "xss", "javascript", "browser"},
		Rules:         []string{rule},
	}
}

var (
	angularJS = regexp.MustCompile(`(?i)\s(?:data-|x-)?ng-app[\s=>]|angular(?:[.-]\d[\w.]*)?(?:\.min)?\.js|angular\.module\(`)
	vueJS     = regexp.MustCompile(`(?i)/vue(?:@[\w.]+)?(?:/dist/vue)?(?:[.-][\w.]*)?\.js|new Vue\(|(?:Vue\.)?createApp\(`)
)

// templatePages returns the paths of collected HTML pages that load
// AngularJS or Vue.
func templatePages(env *engine.Env) map[string]bool {
	out := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if isHTML(ex) && (angularJS.Match(ex.Body) || vueJS.Match(ex.Body)) {
			out[ex.Request.URL.Path] = true
		}
	}
	return out
}

func isHTML(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html")
}

// candidate is a parameter whose value came back raw, to be loaded in the
// browser.
type candidate struct {
	point   inject.Point
	url     string
	ex      *httpx.Exchange
	marker  string
	payload string
	product string
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	pages := templatePages(env)
	if len(pages) == 0 {
		return nil
	}
	var cands []candidate
	tested := 0
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Method != http.MethodGet || (p.Location != inject.LocQuery && p.Location != inject.LocPath) ||
			!pages[p.URL.Path] || !env.AllowsPoint(p) || tested >= maxPoints {
			continue
		}
		tested++
		if c, ok := reflectRaw(ctx, env, p); ok {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		var where []string
		for _, c := range cands[:min(len(cands), 5)] {
			where = append(where, c.point.URL.Path+" ("+c.point.Name+")")
		}
		env.Note("template expressions come back raw on AngularJS or Vue pages: " + strings.Join(where, ", ") +
			"; confirming that the framework evaluates them needs Chrome or Chromium (set --browser)")
		return nil
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); template injection was not confirmed")
		return nil
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := confirm(ctx, tab, c); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// reflectRaw sends a marker and an expression, and reports whether both
// came back unchanged in an HTML response.
func reflectRaw(ctx context.Context, env *engine.Env, p inject.Point) (candidate, bool) {
	a, b := inject.Number(101, 999), inject.Number(11, 99)
	marker := inject.Token(10)
	expr := "{{" + strconv.Itoa(a) + "*" + strconv.Itoa(b) + "}}"
	req, err := p.Build(ctx, marker+expr, inject.Replace)
	if err != nil {
		return candidate{}, false
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || !isHTML(ex) || !bytes.Contains(ex.Body, []byte(marker+expr)) {
		return candidate{}, false
	}
	return candidate{point: p, url: req.URL.String(), ex: ex, marker: marker, payload: marker + expr,
		product: strconv.Itoa(a * b)}, true
}

// rendered reads the page after its scripts ran: the document, and the
// framework's version.
const rendered = `(() => {
  let fw = '';
  if (window.angular && angular.version) fw = 'AngularJS ' + angular.version.full;
  else if (window.Vue && Vue.version) fw = 'Vue ' + Vue.version;
  return JSON.stringify({html: document.documentElement.outerHTML, fw: fw});
})()`

// confirm loads the page in the browser: the framework evaluated the
// expression when the marker is followed by the product, and nowhere by
// the expression.
func confirm(ctx context.Context, tab *browser.Tab, c candidate) *finding.Finding {
	if err := tab.Navigate(ctx, c.url); err != nil {
		return nil
	}
	raw, err := browser.Evaluate[string](tab, rendered)
	if err != nil {
		return nil
	}
	var page struct {
		HTML string `json:"html"`
		FW   string `json:"fw"`
	}
	if json.Unmarshal([]byte(raw), &page) != nil ||
		!strings.Contains(page.HTML, c.marker+c.product) || strings.Contains(page.HTML, c.marker+"{{") {
		return nil
	}
	ev := c.ex.Evidence()
	ev.Payload = c.payload
	ev.Highlight = c.payload
	ev.Data = map[string]string{
		"rendered": c.marker + c.product,
		"how": "the response reflects the expression raw, and in the browser the page shows its result instead: " +
			"the framework compiled the input as part of its template",
	}
	if page.FW != "" {
		ev.Data["framework"] = page.FW
	}
	return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: c.point.URL.String(), Method: c.point.Method, Parameter: c.point.Name,
			ParameterIn: string(c.point.Location)},
		Evidence: ev}
}
