package ssti

import (
	"context"
	"html"
	"net/url"
	"regexp"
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

const ruleEL = "inject.el"

// elForm is how an expression reaches an expression language engine: the
// whole value (replace: SpEL's parseExpression, OGNL's getValue, MVEL), or
// a delimited expression appended to it (templates).
type elForm struct {
	name, open, close string
	replace           bool
	engines           string
}

var elForms = []elForm{
	{name: "whole value", replace: true, engines: "SpEL, OGNL, MVEL, JEXL"},
	{name: "dollar-curly", open: "${", close: "}", engines: "Jakarta EL, JSP EL, Spring EL in Thymeleaf"},
	{name: "hash-curly", open: "#{", close: "}", engines: "SpEL templates, Jakarta EL (deferred)"},
	{name: "percent-curly", open: "%{", close: "}", engines: "OGNL (Struts 2)"},
	// Closing a quoted string the value is placed in, joining the
	// expression, and reopening it (Struts 2's type conversion error, S2-007:
	// '<value>' evaluated as OGNL).
	{name: "quoted-string", open: "' + (", close: ") + '", replace: true, engines: "OGNL in a quoted string (Struts 2)"},
}

func (f elForm) wrap(e string) string { return f.open + e + f.close }

func (f elForm) mode() inject.Mode {
	if f.replace {
		return inject.Replace
	}
	return inject.Append
}

// elErrors match the exceptions expression language engines throw for an
// expression they can't parse.
var elErrors = regexp.MustCompile(`SpelParseException|SpelEvaluationException|\bEL1\d{3}E:|org\.springframework\.expression\.ParseException|` +
	`(?:jakarta|javax)\.el\.(?:ELException|PropertyNotFoundException|MethodNotFoundException)|org\.apache\.el\.parser\.ParseException|` +
	`ognl\.(?:ExpressionSyntaxException|OgnlException|NoSuchPropertyException)|Malformed OGNL expression|` +
	`org\.mvel2\.(?:CompileException|PropertyAccessException)|org\.apache\.commons\.jexl3\.JexlException`)

// elSleeps are a harmless call to Thread.sleep in each engine's syntax:
// {ms} milliseconds. OGNL needs a long (it would choose sleep(Duration)).
var elSleeps = []struct {
	form, expr, engines string
}{
	{"whole value", "T(java.lang.Thread).sleep({ms})", "SpEL"},
	{"whole value", "@java.lang.Thread@sleep({ms}L)", "OGNL"},
	{"whole value", "Thread.sleep({ms})", "MVEL"},
	{"hash-curly", "T(java.lang.Thread).sleep({ms})", "SpEL template"},
	{"dollar-curly", "T(java.lang.Thread).sleep({ms})", "Spring EL"},
	{"dollar-curly", "Thread.sleep({ms})", "Jakarta EL"},
	{"hash-curly", "Thread.sleep({ms})", "Jakarta EL"},
	{"percent-curly", "@java.lang.Thread@sleep({ms}L)", "OGNL (Struts 2)"},
}

func formNamed(name string) elForm {
	for _, f := range elForms {
		if f.name == name {
			return f
		}
	}
	return elForm{}
}

func (t *elTester) send(ctx context.Context, f elForm, expr string) (*httpx.Exchange, string, error) {
	payload := f.wrap(expr)
	req, err := t.p.Build(ctx, payload, f.mode())
	if err != nil {
		return nil, "", err
	}
	ex, err := t.env.HTTP.Do(req)
	return ex, payload, err
}

type elTester struct {
	env   *engine.Env
	p     inject.Point
	probe *facts.Probed
}

// removed reports whether the input loses a character of f's delimiters
// (the shared probe showed every reflection without it).
func (t *elTester) removed(f elForm) bool {
	d := f.open + f.close
	for i := 0; i < len(d); i++ {
		if t.probe.InputRemoved(d[i]) {
			return true
		}
	}
	return false
}

func (t *elTester) finding(technique, payload string, conf finding.Confidence, ex *httpx.Exchange, highlight string, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	data["technique"] = technique
	ev.Data = data
	return &finding.Finding{
		RuleID: ruleEL, Confidence: conf,
		Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name, ParameterIn: string(t.p.Location)},
		Evidence: ev,
	}
}

// elTest looks for expression language injection the template syntaxes
// don't find: the whole value evaluated, Struts' %{...}, parse errors, and
// (intrusive) a delay.
func elTest(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	t := &elTester{env: env, p: p, probe: facts.Survival(ctx, env, p)}
	// Not gated on the value being shown: the whole value evaluated shows
	// only its result.
	if f := t.evaluated(ctx); f != nil {
		return f
	}
	base, _, err := t.send(ctx, elForm{replace: false}, "")
	if err != nil || base == nil {
		return nil
	}
	if f := t.errorBased(ctx, base); f != nil {
		return f
	}
	if env.Allows(engine.Intrusive) && base.Duration < env.Settings.TimeDelay/2 {
		if f := t.delay(ctx); f != nil {
			return f
		}
		return t.propertyPath(ctx)
	}
	return nil
}

// propertyPathSleep is SpEL in a property path's index: Spring Data's
// projection binding (ProjectedPayload, form fields bound by name) reads
// name[expr] as a property path and evaluates the index as SpEL (Spring
// Data Commons before 2.0.6 and 1.13.11, CVE-2018-1273). Type references
// (T(...)) aren't resolved there, so Thread is reached through #this's class.
const propertyPathSleep = "#this.getClass().forName('java.lang.Thread').sleep({ms})"

// renamed is the point with its parameter sent under name instead (the
// original name dropped from a form body), its value as it was.
func (t *elTester) renamed(name string) (inject.Point, bool) {
	q := t.p
	switch q.Location {
	case inject.LocForm:
		b := url.Values{}
		for k, vs := range t.p.Body {
			if k != t.p.Name {
				b[k] = append([]string(nil), vs...)
			}
		}
		q.Body = b
	case inject.LocQuery:
		u := *t.p.URL
		v := u.Query()
		v.Del(t.p.Name)
		u.RawQuery = v.Encode()
		q.URL = &u
	default:
		return q, false
	}
	q.Name = name
	return q, true
}

// propertyPath sends the parameter named <name>[<Thread.sleep(n), in SpEL>]
// with its usual value: the answer delayed as asked (inject.ConfirmDelay)
// means the name's index ran as SpEL. Java sites only (the stack shows it).
func (t *elTester) propertyPath(ctx context.Context) *finding.Finding {
	if !stack.Of(t.env).Shows(stack.Language, "java") || strings.ContainsAny(t.p.Name, "[]") {
		return nil
	}
	var last *httpx.Exchange
	var lastName string
	send := func(ctx context.Context, secs int) (time.Duration, error) {
		name := t.p.Name + "[" + strings.ReplaceAll(propertyPathSleep, "{ms}", strconv.Itoa(secs*1000)) + "]"
		q, ok := t.renamed(name)
		if !ok {
			return 0, inject.ErrUnsendable
		}
		req, err := q.Build(ctx, t.p.Value, inject.Replace)
		if err != nil {
			return 0, err
		}
		ex, err := t.env.HTTP.Do(req)
		if err != nil {
			return 0, err
		}
		if secs > 0 && last == nil {
			last, lastName = ex, name
		}
		return ex.Duration, nil
	}
	res, ok, err := inject.ConfirmDelay(ctx, t.env.Settings.TimeDelay, send)
	if err != nil || !ok || last == nil {
		return nil
	}
	return t.finding("property-path delay", lastName+"="+t.p.Value, finding.ConfidenceFirm, last, "",
		map[string]string{"form": "property path", "engines": "SpEL (Spring Data's property paths)", "delay_s": strconv.Itoa(res.Seconds),
			"how": "the parameter sent under its name with a SpEL index calling Thread.sleep(n) delayed the answer as asked"})
}

// shows reports whether s is in ex's page, or in the Location it redirects
// to (Struts 2's redirect result, S2-012: the evaluated value goes in the
// URL, not a page).
func shows(ex *httpx.Exchange, s string) bool {
	return strings.Contains(string(ex.Body), s) || strings.Contains(ex.Response.Header.Get("Location"), s)
}

// evaluated sends a product of two random numbers as the whole value, in
// %{...}, and joined into a quoted string: the product, which the payload
// doesn't hold, twice, in the page or a redirect's Location.
func (t *elTester) evaluated(ctx context.Context) *finding.Finding {
	for _, name := range []string{"whole value", "percent-curly", "quoted-string"} {
		f := formNamed(name)
		if t.removed(f) {
			continue
		}
		try := func() (*httpx.Exchange, string, string, bool) {
			a, b := factors()
			ex, payload, err := t.send(ctx, f, strconv.Itoa(a)+"*"+strconv.Itoa(b))
			if err != nil {
				return nil, "", "", false
			}
			product := strconv.Itoa(a * b)
			return ex, payload, product, shows(ex, product)
		}
		ex, payload, product, ok := try()
		if !ok {
			continue
		}
		if _, _, _, again := try(); !again {
			continue
		}
		// A calculator multiplies too: the engines also join strings,
		// which a math parser can't (and OGNL, by default, can't call
		// String.concat).
		x, y := strings.ToLower(inject.Letters(6)), strings.ToLower(inject.Letters(6))
		cex, cpayload, err := t.send(ctx, f, "'"+x+"'+'"+y+"'")
		if err != nil || !shows(cex, x+y) {
			continue
		}
		return t.finding("evaluation", payload, finding.ConfidenceCertain, ex, product,
			map[string]string{"form": f.name, "engines": f.engines, "confirmed_by": cpayload})
	}
	return nil
}

// errorBased sends an expression broken by an unterminated string in each
// form: an engine's parse exception that a well-formed expression in the
// same form doesn't cause.
func (t *elTester) errorBased(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	text := func(ex *httpx.Exchange) string { return html.UnescapeString(string(ex.Body)) }
	if elErrors.MatchString(text(base)) {
		return nil
	}
	for _, f := range elForms {
		if t.removed(f) {
			continue
		}
		broken := "'"
		if !f.replace {
			broken = "'yw"
		}
		ex, payload, err := t.send(ctx, f, broken)
		if err != nil {
			continue
		}
		m := elErrors.FindString(text(ex))
		if m == "" {
			continue
		}
		ok, _, err := t.send(ctx, f, strconv.Itoa(inject.Number(100, 999)))
		if err != nil || elErrors.MatchString(text(ok)) {
			continue
		}
		return t.finding("error", payload, finding.ConfidenceCertain, ex, m,
			map[string]string{"form": f.name, "engines": f.engines, "error": m})
	}
	return nil
}

// delay calls Thread.sleep through each engine's syntax, confirmed with
// two delays and controls.
func (t *elTester) delay(ctx context.Context) *finding.Finding {
	for _, s := range elSleeps {
		f := formNamed(s.form)
		var last *httpx.Exchange
		var lastPayload string
		send := func(ctx context.Context, secs int) (time.Duration, error) {
			expr := strings.ReplaceAll(s.expr, "{ms}", strconv.Itoa(secs*1000))
			ex, payload, err := t.send(ctx, f, expr)
			if err != nil {
				return 0, err
			}
			if secs > 0 && last == nil {
				last, lastPayload = ex, payload
			}
			return ex.Duration, nil
		}
		res, ok, err := inject.ConfirmDelay(ctx, t.env.Settings.TimeDelay, send)
		if err != nil || !ok {
			continue
		}
		return t.finding("delay", lastPayload, finding.ConfidenceFirm, last, "",
			map[string]string{"form": f.name, "engines": s.engines, "delay_s": strconv.Itoa(res.Seconds)})
	}
	return nil
}
