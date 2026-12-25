// Package ssti detects server-side template injection.
package ssti

import (
	"context"
	"math/rand/v2"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.ssti"

// syntax is a template expression form; {e} is the expression.
type syntax struct{ name, tmpl, engines string }

// removed reports whether the input loses a character s needs (the
// shared probe showed every reflection without it): its payload can't
// reach the template. Output encoding doesn't matter here: the template
// runs on the input before anything is encoded.
func (s syntax) removed(pr *facts.Probed) bool {
	t := strings.ReplaceAll(s.tmpl, "{e}", "1*1")
	for i := 0; i < len(t); i++ {
		if pr.InputRemoved(t[i]) {
			return true
		}
	}
	return false
}

var syntaxes = []syntax{
	{"double-curly", "{{{e}}}", "Jinja2, Twig, Nunjucks, Liquid, Django (filters)"},
	{"dollar-curly", "${{e}}", "FreeMarker, Velocity, Thymeleaf, JSP EL, Mako, Groovy"},
	{"erb", "<%= {e} %>", "ERB, EJS"},
	{"hash-curly", "#{{e}}", "Ruby interpolation, Pug, Slim, Thymeleaf"},
	{"dollar-double-curly", "${{{e}}}", "Spring EL, Pebble"},
	{"thymeleaf-inline", "[[${{e}}]]", "Thymeleaf"},
	{"razor", "@({e})", "Razor"},
	{"smarty", "{{e}}", "Smarty, Dust"},
}

// Check tests each injection point for server-side template injection, and
// then for expression language injection (el.go, rule inject.el): it
// appends template expressions multiplying two random numbers, in the
// syntaxes of the common engines, and looks for the product in the
// response. Reflection can never produce the product (the payload has only
// its factors), and a second pair of numbers must be multiplied too.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.ssti",
		Name: "Server-side template injection",
		Description: "Injects template expressions multiplying random numbers, in the syntaxes of the common " +
			"template engines, and expression language (SpEL, OGNL, Jakarta EL, MVEL) as the whole value or in %{...}, " +
			"looking for the product, the engines' parse errors, and (intrusive) a Thread.sleep delay; with --oob, each engine's " +
			"lookup of an out-of-band host, for templates whose output never shows; and gives pages whose query fills " +
			"their template EJS's and Pug's render options (settings[view options], pretty) set to code printing a product.",
		Phase:         engine.PhaseActive,
		Priority:      1,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation, {Level: engine.Intrusive, Adds: "Expression language payloads that wait, for blind injection."}},
		Tags:          []string{"injection", "ssti"},
		Rules:         []string{rule, ruleEL},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	// Expression languages (SpEL, OGNL, Jakarta EL, MVEL, JEXL) run on
	// Java: their payloads (several a parameter) are sent only where
	// something shows Java.
	profile := stack.Of(env)
	noEL := !profile.Shows(stack.Language, "java")
	if noEL {
		env.Note("skipped expression language payloads (SpEL, OGNL, Jakarta EL, MVEL, JEXL): nothing the scan collected " +
			"shows Java; --stack off sends them")
	}
	// Express pages that render with the query as their data: the
	// engine's options come from it too (EJS, Pug).
	renderOptionsTest(ctx, env)
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		if f := test(ctx, env, p); f != nil {
			env.Emit(*f)
			continue
		}
		// Out of band (--oob): a template rendered where nothing shows.
		oobTest(ctx, env, p, profile)
		if noEL {
			continue
		}
		if f := elTest(ctx, env, p); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// factors returns two random numbers whose product has seven digits.
func factors() (int, int) { return 1000 + rand.IntN(9000), 1000 + rand.IntN(9000) } //nolint:gosec // not security-sensitive

func try(ctx context.Context, env *engine.Env, p inject.Point, s syntax) (*httpx.Exchange, string, string, bool) {
	a, b := factors()
	payload := strings.ReplaceAll(s.tmpl, "{e}", strconv.Itoa(a)+"*"+strconv.Itoa(b))
	req, err := p.Build(ctx, payload, inject.Append)
	if err != nil {
		return nil, "", "", false
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, "", "", false
	}
	product := strconv.Itoa(a * b)
	shown := inject.Landing(ctx, env.HTTP, ex)
	// A value saved and shown on the next page (a profile's name) can be
	// replaced by another request between saving and showing it: the
	// scan's other checks send the same form. Saved again, up to twice.
	for range 2 {
		if shown == ex || strings.Contains(string(shown.Body), product) {
			break
		}
		req, err := p.Build(ctx, payload, inject.Append)
		if err != nil {
			break
		}
		again, err := env.HTTP.Do(req)
		if err != nil {
			break
		}
		ex, shown = again, inject.Landing(ctx, env.HTTP, again)
	}
	return shown, payload, product, strings.Contains(string(shown.Body), product)
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	pr := facts.Survival(ctx, env, p)
	// A template's product is found only where the value comes back: the
	// payloads are appended to it, and rendered with it, so a point whose
	// value (or the value with letters added) shows nowhere has nothing to
	// find.
	if !pr.Shown() {
		return nil
	}
	for _, s := range syntaxes {
		if s.removed(pr) {
			continue
		}
		ex, payload, product, ok := try(ctx, env, p, s)
		if !ok {
			continue
		}
		if _, _, _, again := try(ctx, env, p, s); !again {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = product
		ev.Data = map[string]string{"syntax": s.name, "engines": s.engines}
		return &finding.Finding{
			RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev,
		}
	}
	return nil
}
