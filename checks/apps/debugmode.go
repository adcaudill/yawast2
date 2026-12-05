package apps

import (
	"context"
	"regexp"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DebugMode{}) }

const ruleDebugMode = "app.debug-mode"

// debugPages are the markers of frameworks' debug pages, which only show
// when debugging is on.
var debugPages = []struct {
	framework string
	re        *regexp.Regexp
}{
	{"Django", regexp.MustCompile(`You're seeing this error because you have <code>DEBUG = True</code>|Using the URLconf defined in <code>`)},
	{"Rails", regexp.MustCompile(`<title>Action Controller: Exception caught</title>|Rails\.root: `)},
	{"Symfony", regexp.MustCompile(`<div class="exception-message-wrapper">|class="sf-dump"|Symfony\\Component\\ErrorHandler`)},
	{"Laravel", regexp.MustCompile(`<title>Whoops! There was an error\.</title>|window\.ignite\s*=`)},
	{"Werkzeug", regexp.MustCompile(`<title>[^<]*// Werkzeug Debugger</title>`)},
}

// DebugMode looks for framework debug pages in everything the scan
// collected: pages, the not-found pages the probes triggered, and server
// errors from active checks. Each framework is reported once, with the
// number of responses that showed it; responses another check reported
// (the Werkzeug console, a Symfony profiler) are left to that finding.
type DebugMode struct{}

func (DebugMode) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.debug-mode",
		Name: "Framework debug mode",
		Description: "Recognizes the debug pages of Django, Rails, Symfony, Laravel, and Werkzeug in collected " +
			"responses, including error pages triggered during the scan.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"apps", "debug"},
		Rules:         []string{ruleDebugMode},
	}
}

func (DebugMode) Run(_ context.Context, env *engine.Env) error {
	var all []*httpx.Exchange
	all = append(all, facts.SortedPages(env.KB)...)
	all = append(all, engine.Slice(env.KB, facts.ErrorPages)...)
	all = append(all, env.HTTP.ServerErrors()...)
	for _, d := range debugPages {
		var first *httpx.Exchange
		var match []byte
		n := 0
		for _, ex := range all {
			if env.Reported(ex.Request.URL) {
				continue // a more specific finding (the Werkzeug console) is there
			}
			if m := d.re.Find(ex.Body); m != nil {
				n++
				if first == nil {
					first, match = ex, m
				}
			}
		}
		if first == nil {
			continue
		}
		ev := first.Evidence()
		ev.Highlight = string(match)
		ev.Data = map[string]string{"framework": d.framework, "responses": strconv.Itoa(n)}
		env.Emit(finding.Finding{RuleID: ruleDebugMode, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: first.Request.URL.String(), Method: first.Request.Method},
			Key:      d.framework, Evidence: ev})
	}
	return nil
}
