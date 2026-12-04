package web

import (
	"context"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/errmsg"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Errors{}) }

const ruleDetailedError = "http.errors.detailed"

// Errors finds detailed error messages (stack traces, framework and
// database errors) in responses, using the rules from the Burp Suite
// error-message checks extension.
//
// It runs after all other checks so it also sees server errors (5xx)
// triggered by active probes. Database errors that appear only in probe
// responses are left to the SQL injection check. Each distinct error is
// reported once, with the number of responses that showed it.
type Errors struct{}

func (Errors) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.errors",
		Name: "Detailed error messages",
		Description: "Detects stack traces and framework or database error messages in collected pages and in " +
			"server errors triggered during the scan.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"errors", "disclosure"},
		Rules:         []string{ruleDetailedError},
	}
}

// lowerConfidence maps the data's confidence one step down: a text match
// shows an error-like message, not that it is a real, leaked error.
var lowerConfidence = map[string]finding.Confidence{
	"certain": finding.ConfidenceFirm, "firm": finding.ConfidenceTentative, "tentative": finding.ConfidenceTentative,
}

// dedicatedPages already have more specific rules (ELMAH, Trace.axd).
var dedicatedPages = map[string]bool{"/elmah.axd": true, "/trace.axd": true, "/Trace.axd": true}

func (Errors) Run(_ context.Context, env *engine.Env) error {
	rules := errmsg.Default()

	type source struct {
		ex    *httpx.Exchange
		probe bool
	}
	var sources []source
	collected := map[*httpx.Exchange]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		sources = append(sources, source{ex, false})
		collected[ex] = true
	}
	for _, ex := range engine.Slice(env.KB, facts.ErrorPages) {
		sources = append(sources, source{ex, false})
		collected[ex] = true
	}
	for _, ex := range env.HTTP.ServerErrors() {
		if !collected[ex] {
			sources = append(sources, source{ex, true})
		}
	}

	type report struct {
		f     finding.Finding
		count int
	}
	var order []string
	reports := map[string]*report{}
	for _, s := range sources {
		if dedicatedPages[s.ex.Request.URL.Path] {
			continue
		}
		for _, m := range errmsg.Find(rules, s.ex.Body, s.ex.Response.Header.Get("Content-Type")) {
			if s.probe && m.Rule.Database() {
				continue // the SQL injection check owns these
			}
			key := m.Rule.Platform + ": " + m.Text
			if r, ok := reports[key]; ok {
				r.count++
				continue
			}
			conf, ok := lowerConfidence[strings.ToLower(m.Rule.Confidence)]
			if !ok {
				conf = finding.ConfidenceTentative
			}
			ev := s.ex.Evidence()
			ev.Highlight = m.Context
			trigger := "page"
			if s.probe {
				trigger = "probe"
				if s.ex.RequestBody != nil || s.ex.Request.URL.RawQuery != "" {
					ev.Payload = s.ex.Request.URL.RawQuery
					if len(s.ex.RequestBody) > 0 {
						ev.Payload = string(s.ex.RequestBody)
					}
				}
			}
			ev.Data = map[string]string{
				"platform": m.Rule.Platform, "match": m.Text, "triggered_by": trigger,
				"status": strconv.Itoa(s.ex.Response.StatusCode), "data_severity": m.Rule.Severity,
			}
			reports[key] = &report{count: 1, f: finding.Finding{
				RuleID:     ruleDetailedError,
				Title:      "Detailed Error Message (" + m.Rule.Platform + ")",
				Confidence: conf,
				Location:   finding.Location{URL: s.ex.Request.URL.String(), Method: s.ex.Request.Method},
				Key:        key,
				Evidence:   ev,
			}}
			order = append(order, key)
		}
	}
	for _, k := range order {
		r := reports[k]
		r.f.Evidence.Data["responses"] = strconv.Itoa(r.count)
		env.Emit(r.f)
	}
	return nil
}
