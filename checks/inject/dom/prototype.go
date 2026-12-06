package dom

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Prototype{}) }

const rulePrototype = "inject.prototype-pollution.client"

// maxPrototypePages bounds the pages loaded.
const maxPrototypePages = 10

// prototypeForms are the key forms that reach Object.prototype through a
// parser that writes nested keys into an object; %s is the property.
var prototypeForms = []string{"__proto__[%s]", "__proto__.%s", "constructor[prototype][%s]", "constructor.prototype.%s"}

// Prototype finds client-side prototype pollution: a page's own scripts
// (query-string and fragment parsers, deep merges) writing a key such as
// __proto__[x] into an object, so x is set on Object.prototype and every
// object in the page inherits it. Each page with scripts is loaded twice in
// the headless browser, with the four key forms in the query string and
// then in the fragment, each naming a random property with a random value;
// after the scripts run, the check reads which of those properties
// Object.prototype now has. Only the page's own code can have set them, so
// a result is certain. It needs Chrome or Chromium.
type Prototype struct{}

func (Prototype) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.prototype-pollution",
		Name: "Client-side prototype pollution",
		Description: "Loads pages in headless Chrome with __proto__[x], __proto__.x, constructor[prototype][x], and " +
			"constructor.prototype.x in the query string and the fragment, and reads whether the page's scripts set x " +
			"on Object.prototype.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"injection", "javascript", "browser"},
		Rules:         []string{rulePrototype},
	}
}

var scriptTag = regexp.MustCompile(`(?i)<script[\s>]`)

// prototypePages returns HTML pages with scripts, one per path.
func prototypePages(env *engine.Env) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		if !isHTML(ex) || !strings.EqualFold(u.Host, env.Target.Host) || seen[u.Path] || !scriptTag.Match(ex.Body) {
			continue
		}
		seen[u.Path] = true
		out = append(out, u)
		if len(out) == maxPrototypePages {
			break
		}
	}
	return out
}

// polluted reads which of the properties Object.prototype has, with value.
const polluted = `JSON.stringify(%s.filter(k => Object.prototype.hasOwnProperty.call(Object.prototype, k) && Object.prototype[k] === %s))`

func (Prototype) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	pages := prototypePages(env)
	if len(pages) == 0 {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("no Chrome or Chromium found (set --browser); client-side prototype pollution was not tested")
		return nil
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + "); client-side prototype pollution was not tested")
		return nil
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })

	found := map[string]bool{} // source|form, reported once per site
	for _, page := range pages {
		for _, where := range []string{"query", "fragment"} {
			if err := ctx.Err(); err != nil {
				return err
			}
			for _, f := range pollute(ctx, tab, page, where, found) {
				env.Emit(f)
			}
		}
	}
	return nil
}

// pollute loads page with the key forms in the query string or the
// fragment, and returns a finding for each form that reached
// Object.prototype (and hasn't been reported).
func pollute(ctx context.Context, tab *browser.Tab, page *url.URL, where string, found map[string]bool) []finding.Finding {
	value := markPrefix + strings.ToLower(inject.Letters(8))
	props := make([]string, len(prototypeForms))
	keys := make([]string, len(prototypeForms))
	for i, form := range prototypeForms {
		props[i] = markPrefix + strings.ToLower(inject.Letters(8))
		keys[i] = strings.Replace(form, "%s", props[i], 1)
	}
	pairs := make([]string, len(keys))
	for i, k := range keys {
		pairs[i] = k + "=" + value
	}
	u := *page
	u.Fragment, u.RawFragment = "", ""
	if where == "query" {
		if u.RawQuery != "" {
			u.RawQuery += "&"
		}
		u.RawQuery += strings.Join(pairs, "&")
	}
	load := u.String()
	if where == "fragment" {
		load += "#" + strings.Join(pairs, "&")
	}
	if err := tab.Navigate(ctx, load); err != nil {
		return nil
	}
	propsJSON, _ := json.Marshal(props)
	valueJSON, _ := json.Marshal(value)
	raw, err := browser.Evaluate[string](tab, strings.Replace(strings.Replace(polluted, "%s", string(propsJSON), 1), "%s", string(valueJSON), 1))
	_ = tab.Navigate(ctx, "about:blank") // leave the page, so nothing carries over
	if err != nil {
		return nil
	}
	var set []string
	if json.Unmarshal([]byte(raw), &set) != nil {
		return nil
	}
	var out []finding.Finding
	for i, prop := range props {
		if !contains(set, prop) {
			continue
		}
		form := strings.Replace(prototypeForms[i], "%s", "x", 1)
		if found[where+"|"+form] {
			continue
		}
		found[where+"|"+form] = true
		out = append(out, finding.Finding{
			RuleID: rulePrototype, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: page.String(), Method: "GET", Parameter: form, ParameterIn: where},
			Key:      where + " " + form,
			Evidence: finding.Evidence{
				Payload:   keys[i] + "=" + value,
				Highlight: "Object.prototype." + prop + " = " + strconv.Quote(value),
				Data: map[string]string{
					"url": load, "source": where, "key": form,
					"how": "after the page's scripts ran, Object.prototype had the property the key named, with its value",
				},
			},
		})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
