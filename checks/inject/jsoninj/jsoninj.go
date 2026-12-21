// Package jsoninj detects input written into a JSON response without
// escaping: a value with a quote ends its string and adds a member of its
// own.
package jsoninj

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.json"

// maxPoints bounds the parameters tried.
const maxPoints = 60

// Check finds parameters a JSON response repeats, then sends each a value
// that closes its string and adds a member ("...","ywKEY":"..."): a
// response that parses with that member, or fails to parse where the
// plain value's did, built its JSON by joining strings (ASVS V1.2.3). The
// injected member is inert: a key nobody reads.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.json",
		Name: "JSON injection",
		Description: "Sends parameters a JSON response repeats with a value that closes its string and adds a member of " +
			"its own, and reports responses that take the member, or stop parsing, where the plain value's parsed.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "json"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	tried := 0
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tried >= maxPoints {
			break
		}
		if !env.AllowsPoint(p) || (p.Location != inject.LocQuery && p.Location != inject.LocForm && p.Location != inject.LocJSON) {
			continue
		}
		k := p.Method + " " + p.URL.Path + " " + p.Name
		if seen[k] {
			continue
		}
		seen[k] = true
		if f, sent := test(ctx, env, p); f != nil {
			env.Emit(*f)
		} else if sent {
			tried++
		}
	}
	return nil
}

func isJSON(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return strings.Contains(ct, "json") && !strings.Contains(ct, "javascript")
}

// hasKey reports a JSON document with an object member named key, at any
// depth.
func hasKey(v any, key string) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x[key]; ok {
			return true
		}
		for _, e := range x {
			if hasKey(e, key) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasKey(e, key) {
				return true
			}
		}
	}
	return false
}

// test reports p's finding, and whether its response repeated the plain
// value (so the injection was sent).
func test(ctx context.Context, env *engine.Env, p inject.Point) (*finding.Finding, bool) {
	marker := "yw" + inject.Letters(8)
	req, err := p.Build(ctx, marker, inject.Replace)
	if err != nil {
		return nil, false
	}
	base, err := env.HTTP.Do(req)
	if err != nil || !isJSON(base) || !json.Valid(base.Body) || !strings.Contains(string(base.Body), `"`+marker+`"`) {
		return nil, false // not a JSON answer that repeats the value as a whole string
	}
	key := "yw" + inject.Letters(8)
	end := "yw" + inject.Letters(8)
	payload := marker + `","` + key + `":"` + end
	req, err = p.Build(ctx, payload, inject.Replace)
	if err != nil {
		return nil, true
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || !isJSON(ex) {
		return nil, true
	}
	var doc any
	var conf finding.Confidence
	how := ""
	switch {
	case json.Unmarshal(ex.Body, &doc) == nil && hasKey(doc, key):
		conf, how = finding.ConfidenceCertain, "the value closed its string and the response has the member it added ("+key+")"
	case !json.Valid(ex.Body) && strings.Contains(string(ex.Body), marker+`","`+key):
		conf, how = finding.ConfidenceFirm, "the value's quote is written as it is, and the response no longer parses as JSON"
	default:
		return nil, true
	}
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = marker + `","` + key
	ev.Data = map[string]string{"how": how}
	ev.Related = []finding.Exchange{base.Exchange("The plain value")}
	return &finding.Finding{RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
		Evidence: ev}, true
}
