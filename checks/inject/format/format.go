// Package format detects format string injection: input used as the
// format of printf-style functions (C, PHP, Java, Python's %) or of
// Python's str.format.
package format

import (
	"context"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.format-string"

// formatErrors are what runtimes say when a format string asks for
// arguments it wasn't given.
var formatErrors = regexp.MustCompile(`MissingFormatArgumentException|UnknownFormatConversionException|` +
	`not enough arguments for format string|Replacement index \d+ out of range|IndexError: tuple index out of range|` +
	`(?:sprintf|printf|vsprintf)\(\): Too few arguments|ArgumentCountError: \d+ arguments are required`)

// Check sends, for parameters whose value the page shows, a format
// directive between two markers: printf's %08x (eight hexadecimal digits
// from the stack or an argument, where the literal should come back), and
// Python's {0.__class__.__name__} (the name of the object formatted). The
// directive replaced by its output is certain; a runtime's error about
// missing format arguments, firm. Directives that write (%n) are never
// sent.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.format",
		Name: "Format string injection",
		Description: "For parameters the page shows, sends a printf directive (%08x) and a Python str.format field " +
			"between markers, and reports those whose output replaces them, or that cause format errors.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || p.Location == inject.LocHeader || p.Location == inject.LocCookie {
			continue
		}
		if f := test(ctx, env, p); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

func send(ctx context.Context, env *engine.Env, p inject.Point, payload string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, payload, inject.Replace)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	a, b := "yw"+inject.Letters(6), inject.Letters(6)+"yw"
	base, err := send(ctx, env, p, a+b)
	if err != nil || !strings.Contains(string(base.Body), a+b) || formatErrors.Match(base.Body) {
		return nil // not shown, or the page fails anyway
	}
	for _, t := range []struct {
		name, directive string
		out             *regexp.Regexp
	}{
		{"printf", "%08x", regexp.MustCompile(regexp.QuoteMeta(a) + `[0-9a-fA-F]{8}` + regexp.QuoteMeta(b))},
		{"python-format", "{0.__class__.__name__}", regexp.MustCompile(regexp.QuoteMeta(a) + `[A-Za-z_]\w{1,40}` + regexp.QuoteMeta(b))},
	} {
		if ctx.Err() != nil {
			return nil
		}
		payload := a + t.directive + b
		ex, err := send(ctx, env, p, payload)
		if err != nil {
			continue
		}
		body := string(ex.Body)
		conf := finding.Confidence(0)
		var shown string
		switch {
		case !strings.Contains(body, payload) && t.out.MatchString(body):
			conf, shown = finding.ConfidenceCertain, t.out.FindString(body)
		case formatErrors.MatchString(body):
			conf, shown = finding.ConfidenceFirm, formatErrors.FindString(body)
		default:
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = shown
		ev.Data = map[string]string{"technique": t.name, "shown": shown}
		return &finding.Finding{RuleID: rule, Confidence: conf,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev}
	}
	return nil
}
