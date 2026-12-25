// Package nosqli detects NoSQL injection: input that reaches a document
// database's query as an operator object, or as JavaScript in $where.
package nosqli

import (
	"context"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.nosqli"

// Check tests each injection point for NoSQL injection, validated against
// MongoDB behind Express, PHP, and Flask (test/labs/nosqli):
//
//   - Operators. The value is sent as an object: {"$op": x} in JSON bodies,
//     name[$op]=x in query strings and forms (which Express, PHP, and Rack
//     parse into the same object). An invented operator that MongoDB names
//     in its error ("unknown operator: $yw...") proves the object reached
//     the query. Without errors, $ne and $eq on a random value must differ
//     from each other, $eq must behave like the plain random value, and
//     both rounds must agree: only a database reading the operators does
//     that. For a login, the password field gets the same operator, which
//     is how such forms are bypassed.
//   - JavaScript ($where). A quote that breaks the expression (a SyntaxError
//     that an escaped quote doesn't cause), true and false JavaScript
//     conditions, and, at the intrusive level, sleep() run once per query
//     (a random guard variable, since $where runs per document).
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.nosqli",
		Name: "NoSQL injection",
		Description: "Sends query operators as objects (JSON, and name[$op] in query strings and forms) and " +
			"JavaScript conditions for $where, and looks for MongoDB errors, operator-dependent responses, and " +
			"(intrusive) delays.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation, {Level: engine.Intrusive, Adds: "JavaScript ($where) payloads that make MongoDB wait, for blind injection."}},
		Tags:          []string{"injection", "nosqli"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	short := facts.Shorten(env)
	defer short.Note()
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		t := &tester{env: env, p: p, short: short.Is(ctx, p), probe: facts.Survival(ctx, env, p)}
		if f := t.run(ctx); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

type tester struct {
	env *engine.Env
	p   inject.Point
	// short: the address refuses every value (facts.Refused), so only the
	// payloads most likely to show anything there are sent.
	short bool
	// probe is what the input does to special characters: a payload that
	// needs one it removes isn't sent.
	probe *facts.Probed
}

// object sends the point's value as {op: arg} (an empty op: arg itself),
// with the same for the siblings.
func (t *tester) object(ctx context.Context, op, arg string, sibs map[string]string) (*httpx.Exchange, error) {
	req, err := t.p.Object(ctx, op, arg, sibs)
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

// append sends the original value followed by payload.
func (t *tester) append(ctx context.Context, payload string) (*httpx.Exchange, error) {
	req, err := t.p.Build(ctx, payload, inject.Append)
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
		Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name,
			ParameterIn: string(t.p.Location)},
		Evidence: ev,
	}
}

func (t *tester) run(ctx context.Context) *finding.Finding {
	switch t.p.Location {
	case inject.LocJSON, inject.LocQuery, inject.LocForm:
		if f := t.operatorError(ctx); f != nil {
			return f
		}
		if f := t.operatorBoolean(ctx); f != nil {
			return f
		}
	case inject.LocPath:
		// No operator objects in a path, but JavaScript can be: Juice Shop's
		// /rest/track-order/:id is $where: "this.orderId === '" + id + "'".
	}
	base, err := t.append(ctx, "")
	if err != nil {
		return nil
	}
	if f := t.jsError(ctx, base); f != nil {
		return f
	}
	if f := t.jsBoolean(ctx, base); f != nil {
		return f
	}
	if t.env.Allows(engine.Intrusive) && base.Duration < t.env.Settings.TimeDelay/2 {
		return t.jsTime(ctx)
	}
	return nil
}

// text is a response body as an error message reads: entities decoded,
// JSON-escaped quotes undone.
func text(ex *httpx.Exchange) string {
	return html.UnescapeString(strings.NewReplacer(`\"`, `"`, `\u0027`, "'", `\u0024`, "$").Replace(string(ex.Body)))
}

// operatorError sends an invented operator: MongoDB rejects it by name.
func (t *tester) operatorError(ctx context.Context) *finding.Finding {
	op := "$yw" + strings.ToLower(inject.Letters(8))
	ex, err := t.object(ctx, op, "1", nil)
	if err != nil {
		return nil
	}
	msg := "unknown operator: " + op
	if !strings.Contains(text(ex), msg) {
		return nil
	}
	return t.finding("operator error", t.p.Name+"["+op+"]=1", finding.ConfidenceCertain, ex,
		map[string]string{"error": msg, "dbms": "MongoDB", "form": t.form(op)})
}

// form describes how an operator was sent.
func (t *tester) form(op string) string {
	if t.p.Location == inject.LocJSON {
		return `{"` + op + `": ...}`
	}
	return t.p.Name + "[" + op + "]=..."
}

var passwordField = regexp.MustCompile(`(?i)pass|pwd`)

// operatorBoolean compares $ne and $eq on a random value with the plain
// random value: $eq must match it, $ne must not, three times. A login's password
// field gets the same operator.
func (t *tester) operatorBoolean(ctx context.Context) *finding.Finding {
	sibNames := t.p.Siblings(passwordField.MatchString)
	type round struct {
		control, eq, ne *httpx.Exchange
		vals            []string
	}
	var rounds []round
	// $ne between the two it's compared with, which must agree: a page
	// that changes under the scan's other requests (BookStack's not-found
	// page, listing recent changes while other checks renamed the page)
	// changes between them too. The second round in reverse, the third
	// $ne first: a page that answers at random from a few (xenon's search,
	// a quip a request) lines up by chance twice now and then, three times
	// hardly.
	for i := range 3 {
		r := "yw" + strings.ToLower(inject.Letters(10))
		sibs := map[string]string{}
		vals := []string{r}
		for _, s := range sibNames {
			v := "yw" + strings.ToLower(inject.Letters(10))
			sibs[s], vals = v, append(vals, v)
		}
		var c, eq, ne *httpx.Exchange
		var err1, err2, err3 error
		switch i {
		case 0:
			c, err1 = t.object(ctx, "", r, sibs)
			ne, err3 = t.object(ctx, "$ne", r, sibs)
			eq, err2 = t.object(ctx, "$eq", r, sibs)
		case 2:
			ne, err3 = t.object(ctx, "$ne", r, sibs)
			c, err1 = t.object(ctx, "", r, sibs)
			eq, err2 = t.object(ctx, "$eq", r, sibs)
		default:
			eq, err2 = t.object(ctx, "$eq", r, sibs)
			ne, err3 = t.object(ctx, "$ne", r, sibs)
			c, err1 = t.object(ctx, "", r, sibs)
		}
		if err1 != nil || err2 != nil || err3 != nil {
			return nil
		}
		// $ne answered as the value itself: nothing the other rounds could
		// show changes that.
		if inject.NewComparer(c, c, vals...).Same(ne, c, vals...) {
			return nil
		}
		rounds = append(rounds, round{c, eq, ne, vals})
	}
	var strip []string
	for _, r := range rounds {
		strip = append(strip, r.vals...)
	}
	cmp := inject.NewComparer(rounds[0].control, rounds[1].control, strip...).Learn(rounds[0].control, rounds[2].control)
	if !cmp.Same(rounds[0].control, rounds[1].control, strip...) || !cmp.Same(rounds[0].control, rounds[2].control, strip...) {
		return nil // the page changes by itself
	}
	for _, r := range rounds {
		if !cmp.Same(r.eq, r.control, strip...) || cmp.Same(r.ne, r.control, strip...) {
			return nil
		}
	}
	if !cmp.Same(rounds[0].ne, rounds[1].ne, strip...) || !cmp.Same(rounds[0].ne, rounds[2].ne, strip...) {
		return nil
	}
	data := map[string]string{"dbms": "MongoDB", "form": t.form("$ne"),
		"true_status": strconv.Itoa(rounds[0].ne.Response.StatusCode), "control_status": strconv.Itoa(rounds[0].control.Response.StatusCode),
		"how": "$ne on a random value changes the response, and $eq on it behaves like the value itself"}
	if len(sibNames) > 0 {
		data["with"] = strings.Join(sibNames, ", ")
	}
	f := t.finding("operator", t.p.Name+"[$ne]="+rounds[0].vals[0], finding.ConfidenceFirm, rounds[0].ne, data)
	f.Evidence.Label = "$ne"
	f.Evidence.Diff = inject.DiffLines(rounds[0].control, rounds[0].ne, strip...)
	f.Evidence.Related = []finding.Exchange{rounds[0].eq.Exchange("$eq"), rounds[0].control.Exchange("The random value itself")}
	return f
}

// jsSyntax matches the SyntaxErrors of MongoDB's JavaScript engine
// (SpiderMonkey), and V8's, for an expression a quote broke.
var jsSyntax = regexp.MustCompile(`SyntaxError: (?:'' literal not terminated|unterminated string literal|missing [;)\]] (?:before|after) [a-z ]+|Invalid or unexpected token|Unexpected (?:token|string|identifier|end of input))`)

// jsError breaks the $where expression with a quote; an escaped quote,
// which JavaScript reads as part of the string, must not break it.
func (t *tester) jsError(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	if jsSyntax.MatchString(text(base)) {
		return nil
	}
	for _, q := range []string{"'", `"`} {
		if t.probe.RemovesAny(q) {
			continue
		}
		ex, err := t.append(ctx, q)
		if err != nil {
			continue
		}
		m := jsSyntax.FindString(text(ex))
		if m == "" {
			continue
		}
		conf := finding.ConfidenceFirm
		if esc, err := t.append(ctx, `\`+q); err == nil && !jsSyntax.MatchString(text(esc)) {
			conf = finding.ConfidenceCertain
		}
		return t.finding("javascript error", q, conf, ex, map[string]string{"error": m, "dbms": "MongoDB ($where)"})
	}
	return nil
}

// placeholders takes a template's own marks out, leaving what is sent.
var placeholders = strings.NewReplacer("{a}", "", "{b}", "", "{g}", "", "{ms}", "")

// jsTemplates are JavaScript conditions appended to the value; {a} and
// {b} are numbers, equal for the true condition.
var jsTemplates = []string{
	"' && '{a}'=='{b}",
	`" && "{a}"=="{b}`,
	" && {a}=={b}",
}

// jsBoolean appends a true and a false JavaScript condition: the true one
// behaves like the value, the false one doesn't, twice.
func (t *tester) jsBoolean(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	if t.p.Value == "" || t.short { // refused whatever the value: no condition can show
		return nil
	}
	b2, err := t.append(ctx, "")
	if err != nil {
		return nil
	}
	b3, err := t.append(ctx, "")
	if err != nil {
		return nil
	}
	cmp := inject.NewComparer(base, b2).Learn(base, b3)
	if !cmp.Same(base, b2) || !cmp.Same(base, b3) {
		return nil
	}
	fill := func(tmpl string, a, b int) string {
		return strings.NewReplacer("{a}", strconv.Itoa(a), "{b}", strconv.Itoa(b)).Replace(tmpl)
	}
	for _, tmpl := range jsTemplates {
		if t.probe.RemovesAny(placeholders.Replace(tmpl)) {
			continue
		}
		ok := true
		var payloads []string
		var trueEx, falseEx *httpx.Exchange
		var falses []*httpx.Exchange
		// Three rounds; four when the false condition is a server error, which
		// a server's own trouble also answers (see sqli's errorsHold).
		for round := 0; round < 3 || (round < 4 && falseEx.Response.StatusCode >= 500); round++ {
			// The original value, answered as before (see sqli's boolean).
			if round > 0 {
				if b, err := t.append(ctx, ""); err != nil || !cmp.Same(b, base) {
					ok = false
					break
				}
			}
			a, b := inject.ConditionNumbers()
			tp, fp := fill(tmpl, a, a), fill(tmpl, a, b)
			// Odd rounds false first (see sqli's boolean).
			var te, fe *httpx.Exchange
			var err1, err2 error
			if round%2 == 0 {
				te, err1 = t.append(ctx, tp)
				fe, err2 = t.append(ctx, fp)
			} else {
				fe, err2 = t.append(ctx, fp)
				te, err1 = t.append(ctx, tp)
			}
			if err1 != nil || err2 != nil {
				return nil
			}
			strip := []string{t.p.Value + tp, t.p.Value + fp, tp, fp}
			if !cmp.Same(te, base, strip...) || cmp.Same(fe, base, strip...) {
				ok = false
				break
			}
			payloads, trueEx, falseEx = append(payloads, tp, fp), te, fe
			falses = append(falses, fe)
		}
		// The false conditions agree: the difference is the condition.
		if !ok || !cmp.Same(falses[0], falses[1], payloads...) {
			continue
		}
		f := t.finding("javascript condition", payloads[0]+"  /  "+payloads[1], finding.ConfidenceFirm, falseEx,
			map[string]string{"dbms": "MongoDB ($where)", "true_payload": payloads[0], "false_payload": payloads[1]})
		f.Evidence.Diff = inject.DiffLines(trueEx, falseEx, payloads...)
		return f
	}
	return nil
}

// jsTimeTemplates sleep once per query: $where runs for every document
// scanned, so a random guard variable (MongoDB keeps JavaScript globals
// between queries, hence random) lets only the first sleep. {g} is the
// guard, {ms} the delay; the condition holds whatever the value matched.
var jsTimeTemplates = []string{
	"' || (typeof {g}=='undefined' && ({g}=1, sleep({ms}) || false)) || '",
	`" || (typeof {g}=='undefined' && ({g}=1, sleep({ms}) || false)) || "`,
	" || (typeof {g}=='undefined' && ({g}=1, sleep({ms}) || false)) || 0",
}

func (t *tester) jsTime(ctx context.Context) *finding.Finding {
	for _, tmpl := range jsTimeTemplates {
		if t.probe.RemovesAny(placeholders.Replace(tmpl)) {
			continue
		}
		var last *httpx.Exchange
		var lastPayload string
		send := func(ctx context.Context, secs int) (time.Duration, error) {
			g := "yw" + strings.ToLower(inject.Letters(8))
			p := strings.NewReplacer("{g}", g, "{ms}", strconv.Itoa(secs*1000)).Replace(tmpl)
			ex, err := t.append(ctx, p)
			if err != nil {
				return 0, err
			}
			if secs > 0 && last == nil {
				last, lastPayload = ex, p
			}
			return ex.Duration, nil
		}
		res, ok, err := inject.ConfirmDelay(ctx, t.env.Settings.TimeDelay, send)
		if err != nil || !ok {
			continue
		}
		return t.finding("javascript delay", lastPayload, finding.ConfidenceFirm, last, map[string]string{
			"dbms": "MongoDB ($where)", "delay_s": strconv.Itoa(res.Seconds), "timings": formatTimings(res.Observed)})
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
