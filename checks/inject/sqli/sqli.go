// Package sqli detects SQL injection.
package sqli

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.sqli"

// Check tests each injection point with, in order, error-based, boolean-based,
// and (at the intrusive level) time-based techniques, stopping at the first
// confirmed one.
//
// Payloads only use AND conditions: OR-based payloads can turn a targeted
// UPDATE or DELETE into one that affects every row.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.sqli",
		Name: "SQL injection",
		Description: "Tests parameters for SQL injection using database error messages, boolean " +
			"(true/false) response differences, and, at the intrusive level, time delays.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"injection", "sqli"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range facts.InjectionPoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		t := &tester{env: env, p: p}
		if f := t.run(ctx); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

type tester struct {
	env *engine.Env
	p   inject.Point
}

func (t *tester) send(ctx context.Context, payload string) (*httpx.Exchange, error) {
	req, err := t.p.Build(ctx, payload, inject.Append)
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

func (t *tester) baseline(ctx context.Context) (*httpx.Exchange, error) {
	req, err := t.p.Baseline(ctx)
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

func (t *tester) finding(technique, payload string, conf finding.Confidence, ex *httpx.Exchange, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	if data == nil {
		data = map[string]string{}
	}
	data["technique"] = technique
	ev.Data = data
	if h, ok := data["error"]; ok {
		ev.Highlight = h
	}
	return &finding.Finding{
		RuleID:     rule,
		Confidence: conf,
		Location: finding.Location{
			URL:         t.p.URL.String(),
			Method:      t.p.Method,
			Parameter:   t.p.Name,
			ParameterIn: string(t.p.Location),
		},
		Evidence: ev,
	}
}

func (t *tester) run(ctx context.Context) *finding.Finding {
	b1, err := t.baseline(ctx)
	if err != nil {
		t.env.Log.Debug("baseline failed", "point", t.p.Key(), "err", err)
		return nil
	}
	if f := t.errorBased(ctx, b1); f != nil {
		return f
	}
	if f := t.booleanBased(ctx, b1); f != nil {
		return f
	}
	// Time-based inference needs normal responses well under the delay.
	if t.env.Allows(engine.Intrusive) && b1.Duration < t.env.Settings.TimeDelay/2 {
		return t.timeBased(ctx)
	}
	return nil
}

// errorBased looks for database errors that appear only after injecting
// quoting metacharacters.
func (t *tester) errorBased(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	pre := matchAll(base.Body)
	for _, payload := range []string{"'", `"`, "')", "`", "\\"} {
		ex, err := t.send(ctx, payload)
		if err != nil {
			continue
		}
		h := match(ex.Body)
		if h == nil || pre[h.dbms] {
			continue
		}
		// If a balanced version of the input (e.g. '' inside a string) does
		// not error, the error is tied to SQL parsing of our input.
		conf := finding.ConfidenceFirm
		if ok, _ := t.balancedIsClean(ctx, payload, h.dbms); ok {
			conf = finding.ConfidenceCertain
		}
		return t.finding("error-based", payload, conf, ex, map[string]string{"dbms": h.dbms, "error": h.text})
	}
	return nil
}

// balancedIsClean sends the payload doubled (e.g. ” which SQL treats as an
// escaped quote inside a string) and reports whether the error disappears.
// Payloads without a balanced form report false.
func (t *tester) balancedIsClean(ctx context.Context, payload, dbms string) (bool, error) {
	var balanced string
	switch payload {
	case "'", `"`, "`":
		balanced = payload + payload
	default:
		return false, nil
	}
	ex, err := t.send(ctx, balanced)
	if err != nil {
		return false, err
	}
	h := match(ex.Body)
	return h == nil || h.dbms != dbms, nil
}

// boolTemplate builds a pair of payloads whose only difference is whether the
// injected condition is true; {a} and {b} are replaced with random numbers.
type boolTemplate struct{ context, tmpl string }

var boolTemplates = []boolTemplate{
	{"numeric", " AND {a}={b}"},
	{"numeric", " AND {a}={b}-- -"},
	{"string", "' AND '{a}'='{b}"},
	{"string", "' AND {a}={b}-- -"},
	{"string", "' AND {a}={b}#"},
	{"string", `" AND "{a}"="{b}`},
	{"string", "') AND ('{a}'='{b}"},
	{"numeric", ") AND ({a}={b}"},
}

func fill(tmpl string, a, b int) string {
	return strings.NewReplacer("{a}", strconv.Itoa(a), "{b}", strconv.Itoa(b)).Replace(tmpl)
}

// booleanBased looks for a condition that, when true, leaves the page
// unchanged and, when false, changes it, consistently across two rounds with
// different numbers.
func (t *tester) booleanBased(ctx context.Context, b1 *httpx.Exchange) *finding.Finding {
	if t.p.Value == "" {
		return nil // appended conditions cannot change an empty match
	}
	b2, err := t.baseline(ctx)
	if err != nil {
		return nil
	}
	cmp := inject.NewComparer(b1, b2)
	if !cmp.Same(b1, b2) {
		return nil
	}

	for _, bt := range boolTemplates {
		var trueEx, falseEx []*httpx.Exchange
		var payloads []string
		ok := true
		for round := 0; round < 2 && ok; round++ {
			a := inject.Number(10, 9000)
			tp, fp := fill(bt.tmpl, a, a), fill(bt.tmpl, a, a+inject.Number(1, 50))
			te, err1 := t.send(ctx, tp)
			fe, err2 := t.send(ctx, fp)
			if err1 != nil || err2 != nil {
				ok = false
				break
			}
			strip := []string{t.p.Value + tp, t.p.Value + fp, tp, fp}
			if !cmp.Same(te, b1, strip...) || cmp.Same(fe, b1, strip...) {
				ok = false
				break
			}
			trueEx, falseEx = append(trueEx, te), append(falseEx, fe)
			payloads = append(payloads, tp, fp)
		}
		if !ok {
			continue
		}
		// False responses must agree with each other, so the difference is
		// the condition and not random content.
		if !cmp.Same(falseEx[0], falseEx[1], payloads...) {
			continue
		}
		// The evidence shows all three: the false condition's response (which
		// differs), the true condition's, and the original value's (which
		// match).
		f := t.finding("boolean-based", payloads[0]+"  /  "+payloads[1], finding.ConfidenceFirm, falseEx[0],
			map[string]string{"context": bt.context, "true_payload": payloads[0], "false_payload": payloads[1],
				"true_status": strconv.Itoa(trueEx[0].Response.StatusCode), "false_status": strconv.Itoa(falseEx[0].Response.StatusCode),
				"original_length": strconv.Itoa(len(b1.Body)), "true_length": strconv.Itoa(len(trueEx[0].Body)),
				"false_length": strconv.Itoa(len(falseEx[0].Body))})
		f.Evidence.Label = "False condition (" + payloads[1] + ")"
		trueX := trueEx[0].Exchange("True condition (" + payloads[0] + ")")
		if t, fa := difference(string(trueEx[0].Body), string(falseEx[0].Body), payloads...); t != "" || fa != "" {
			trueX.Highlight, f.Evidence.Highlight = t, fa
			f.Evidence.Data["true_differs"], f.Evidence.Data["false_differs"] = t, fa
		}
		f.Evidence.Related = []finding.Exchange{trueX, b1.Exchange("Original value")}
		return f
	}
	return nil
}

// timeTemplates are SLEEP-style payloads; {d} is the delay in seconds.
var timeTemplates = []struct{ dbms, tmpl string }{
	// MySQL's SLEEP() in a WHERE clause runs once per row examined (minutes
	// on a table scan) or never (no row matches); in a derived table it runs
	// once, whatever the rows.
	{"MySQL", " AND (SELECT 1 FROM (SELECT SLEEP({d}))x)"},
	{"MySQL", "' AND (SELECT 1 FROM (SELECT SLEEP({d}))x) AND '1'='1"},
	{"MySQL", `" AND (SELECT 1 FROM (SELECT SLEEP({d}))x) AND "1"="1`},
	{"MySQL", "' AND (SELECT 1 FROM (SELECT SLEEP({d}))x)-- -"},
	{"MySQL", "') AND (SELECT 1 FROM (SELECT SLEEP({d}))x) AND ('1'='1"},
	{"PostgreSQL", " AND 1=(SELECT 1 FROM PG_SLEEP({d}))"},
	{"PostgreSQL", "' AND 1=(SELECT 1 FROM PG_SLEEP({d}))-- -"},
	{"PostgreSQL", "';SELECT PG_SLEEP({d})-- -"},
	{"Microsoft SQL Server", " WAITFOR DELAY '0:0:{d}'-- -"},
	{"Microsoft SQL Server", "';WAITFOR DELAY '0:0:{d}'-- -"},
}

// profileDBMS maps time-template DBMS names to stack profile databases.
var profileDBMS = map[string]string{"MySQL": "mysql", "PostgreSQL": "postgresql", "Microsoft SQL Server": "mssql"}

// languageDBMS are weaker hints, used when no database has been seen: the
// database a language is most often paired with.
var languageDBMS = map[string]string{"php": "MySQL", "aspnet": "Microsoft SQL Server", "asp": "Microsoft SQL Server"}

// orderedTimeTemplates puts the templates for the database the stack
// profile identified (or, failing that, the one its language usually
// pairs with) first. Nothing is dropped: an error message from one backend
// does not rule out another, and finding the injection matters more than
// the requests saved.
func orderedTimeTemplates(p *stack.Profile) []struct{ dbms, tmpl string } {
	rank := func(dbms string) int {
		if p.Has(stack.Database, profileDBMS[dbms], stack.Tentative) {
			return 0
		}
		for lang, d := range languageDBMS {
			if d == dbms && p.Has(stack.Language, lang, stack.Firm) && len(p.Values(stack.Database)) == 0 {
				return 1
			}
		}
		return 2
	}
	out := slices.Clone(timeTemplates)
	slices.SortStableFunc(out, func(a, b struct{ dbms, tmpl string }) int { return rank(a.dbms) - rank(b.dbms) })
	return out
}

func (t *tester) timeBased(ctx context.Context) *finding.Finding {
	for _, tt := range orderedTimeTemplates(stack.Of(t.env)) {
		var last *httpx.Exchange
		var lastPayload string
		send := func(ctx context.Context, secs int) (time.Duration, error) {
			p := strings.ReplaceAll(tt.tmpl, "{d}", strconv.Itoa(secs))
			ex, err := t.send(ctx, p)
			if err != nil {
				return 0, err
			}
			if secs > 0 && last == nil {
				last, lastPayload = ex, p
			}
			return ex.Duration, nil // excludes rate-limiter waits
		}
		res, ok, err := inject.ConfirmDelay(ctx, t.env.Settings.TimeDelay, send)
		if err != nil || !ok {
			continue
		}
		return t.finding("time-based", lastPayload, finding.ConfidenceFirm, last, map[string]string{
			"dbms":     tt.dbms,
			"timings":  formatTimings(res.Observed),
			"delay_s":  strconv.Itoa(res.Seconds),
			"template": tt.tmpl,
		})
	}
	return nil
}

func formatTimings(ds []time.Duration) string {
	parts := make([]string, len(ds))
	for i, d := range ds {
		parts[i] = d.Round(time.Millisecond).String()
	}
	return strings.Join(parts, ", ")
}

// maxDifference bounds the differing fragment recorded.
const maxDifference = 300

// difference returns where two responses differ: after removing the
// payloads (which pages may echo), the middle that is left once their
// common start and end are taken off, from each, trimmed to whole lines
// where that is short enough. Either may be empty (text only one has).
func difference(a, b string, payloads ...string) (string, string) {
	for _, p := range payloads {
		if p != "" {
			a, b = strings.ReplaceAll(a, p, ""), strings.ReplaceAll(b, p, "")
		}
	}
	if a == b {
		return "", ""
	}
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	ea, eb := len(a), len(b)
	for ea > start && eb > start && a[ea-1] == b[eb-1] {
		ea--
		eb--
	}
	// Widen to whole lines, so the fragment reads as page content.
	ls := strings.LastIndexByte(a[:start], '\n') + 1
	trim := func(s string, end int) string {
		if e := strings.IndexByte(s[end:], '\n'); e >= 0 {
			end += e
		} else {
			end = len(s)
		}
		frag := strings.TrimSpace(s[ls:end])
		if len(frag) > maxDifference {
			frag = strings.TrimSpace(s[start:min(len(s), start+maxDifference)])
		}
		return frag
	}
	return trim(a, ea), trim(b, eb)
}
