package web

import (
	"context"
	"path"
	"regexp"
	"sort"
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
		// notInjection: a database error SQL injection ruled out (an
		// unknown column name: Directus's sort), reported as shown.
		notInjection bool
	}
	var sources []source
	collected := map[*httpx.Exchange]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		sources = append(sources, source{ex, false, false})
		collected[ex] = true
	}
	for _, ex := range engine.Slice(env.KB, facts.ErrorPages) {
		sources = append(sources, source{ex, false, false})
		collected[ex] = true
	}
	pagePaths := map[string]bool{}
	for ex := range collected {
		pagePaths[ex.Request.URL.Path] = true
	}
	// Probe responses arrive in no fixed order; sort them so the response
	// that represents each error, and so its location, is stable.
	var probes []*httpx.Exchange
	for _, ex := range env.HTTP.ServerErrors() {
		if !collected[ex] {
			probes = append(probes, ex)
		}
	}
	sort.SliceStable(probes, func(i, j int) bool {
		return probes[i].Request.URL.String() < probes[j].Request.URL.String()
	})
	for _, ex := range probes {
		sources = append(sources, source{ex, true, false})
	}
	for _, ex := range engine.Slice(env.KB, facts.NotInjectionErrors) {
		sources = append(sources, source{ex, true, true})
	}

	type report struct {
		f     finding.Finding
		count int
	}
	var order []string
	reports := map[string]*report{}
	for _, s := range sources {
		// Pages with their own rules (phpinfo), and locations another check
		// already reported under a specific rule (a WordPress plugin path
		// disclosure, for example), are not reported again as errors.
		if dedicatedPages[s.ex.Request.URL.Path] || env.Reported(s.ex.Request.URL) || productDocs(s.ex) {
			continue
		}
		for _, m := range errmsg.Find(rules, s.ex.Body, s.ex.Response.Header.Get("Content-Type")) {
			if s.probe && m.Rule.Database() && !s.notInjection {
				continue // the SQL injection check owns these
			}
			if jsonData(s.ex, m.Offset) {
				continue
			}
			if placeholder(m.Context, m.Text) {
				continue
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
				Location:   errorLocation(s.ex, s.probe && !pagePaths[s.ex.Request.URL.Path]),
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

// errorLocation is where an error is reported: the request's URL, or, for a
// probe of a name that is not a page of the site (often random, such as a
// soft-404 or handler probe), its directory, so the finding's location and
// fingerprint are the same in every scan. The evidence keeps the request.
func errorLocation(ex *httpx.Exchange, synthetic bool) finding.Location {
	u := *ex.Request.URL
	if synthetic {
		u.Path, u.RawPath, u.RawQuery, u.Fragment = path.Dir(u.Path), "", "", ""
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
	}
	return finding.Location{URL: u.String(), Method: ex.Request.Method}
}

var (
	// jsonKeyBefore is the last key before a position in JSON.
	jsonKeyBefore = regexp.MustCompile(`"([^"\\]{1,64})"\s*:[\s\[{"]*[^"]*$`)
	// errorKey names a JSON field that carries an error.
	errorKey = regexp.MustCompile(`(?i)err|exception|message|msg|detail|trace|stack|cause|reason|fault|problem|title`)
)

// exampleBefore ends text that introduces an example.
var exampleBefore = regexp.MustCompile(`(?i)(?:\bexample|\be\.g\.|\bfor instance|\bsuch as)\s*:?\s*$`)

// placeholder reports whether a match is a form's example, not an error:
// a value naming example (dc=example), one the text introduces as an
// example (OpenProject's LDAP form: "Example: uid=openproject,ou=system,
// dc=example,dc=com"), or an input's placeholder (Gitea's LDAP form:
// placeholder="cn=Search,dc=mydomain,dc=com"). Judged on the match's
// context: Match.Offset counts in the text searched (an HTML page without
// its scripts and styles), not the body.
func placeholder(context, text string) bool {
	if strings.Contains(strings.ToLower(text), "example") {
		return true
	}
	i := strings.Index(context, text)
	if i < 0 {
		return false
	}
	before := context[max(0, i-200):i]
	return exampleBefore.MatchString(before[max(0, len(before)-40):]) || inPlaceholder.MatchString(before)
}

// inPlaceholder ends inside a placeholder attribute's value.
var inPlaceholder = regexp.MustCompile(`(?i)\bplaceholder\s*=\s*(?:"[^"<>]*|'[^'<>]*)$`)

// jsonData reports whether a match is data in a successful JSON answer, not
// an error: a field whose name isn't an error's (Keycloak's
// /admin/serverinfo names its database driver; its LDAP provider's
// template shows ou=groups,dc=example). An API that answers an error with
// 200 still puts it in error, message, or the like.
func jsonData(ex *httpx.Exchange, offset int) bool {
	st := ex.Response.StatusCode
	if st < 200 || st >= 300 || !strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") ||
		offset <= 0 || offset > len(ex.Body) {
		return false
	}
	before := string(ex.Body[max(0, offset-2000):offset])
	m := jsonKeyBefore.FindStringSubmatch(before)
	return m != nil && !errorKey.MatchString(m[1])
}
