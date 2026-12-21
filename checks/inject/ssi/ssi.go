// Package ssi detects server-side include (SSI) and edge side include
// (ESI) injection: input that a server or cache in front of the
// application parses for its directives.
package ssi

import (
	"bytes"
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

const (
	ruleSSI = "inject.ssi"
	ruleESI = "inject.esi"
)

// ssiError is the text Apache httpd (mod_include) and nginx put in place of
// a directive they can't process.
var ssiError = regexp.MustCompile(`\[an error occurred while processing (?:this|the) directive\]`)

// Check sends directives that do nothing outside the response: SSI's set
// and echo of a variable of its own (A<!--#set var="v" value="B"
// --><!--#echo var="v" --> becomes AB), an SSI directive no server has
// (answered with Apache's or nginx's error text), and ESI's remove
// (C<esi:remove>M</esi:remove>D becomes CD). The joined markers aren't in
// what was sent, so reflection can't produce them. exec, include, and
// esi:include are never sent.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.ssi",
		Name: "Server-side and edge side include injection",
		Description: "Appends SSI set and echo directives, an unknown SSI directive, and an ESI remove block to each " +
			"parameter: the markers they join, or SSI's error text, show a server (Apache httpd, nginx) or cache " +
			"(Varnish, CDNs) processing the input. Nothing is executed or included.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "ssi", "esi"},
		Rules:         []string{ruleSSI, ruleESI},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		for _, f := range test(ctx, env, p) {
			env.Emit(f)
		}
	}
	return nil
}

func send(ctx context.Context, env *engine.Env, p inject.Point, payload string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, payload, inject.Append)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

func token() string { return "yw" + strings.ToLower(inject.Letters(10)) }

// setEcho is SSI's set and echo of a variable: a, then b where processed.
func setEcho(a, b string) string {
	v := "yw" + strings.ToLower(inject.Letters(6))
	return a + `<!--#set var="` + v + `" value="` + b + `" --><!--#echo var="` + v + `" -->`
}

// esiRemove is ESI's remove around a marker, between a and b.
func esiRemove(a, b string) string {
	return a + "<esi:remove>" + token() + "</esi:remove>" + b
}

const unknownDirective = "<!--#ywnodirective -->"

// test screens the point with one request holding all three, and confirms
// what it shows with new markers.
func test(ctx context.Context, env *engine.Env, p inject.Point) []finding.Finding {
	// SSI and ESI read the page as served: where the shared probe shows
	// '<' encoded or removed everywhere it lands, no directive can form.
	if !facts.Survival(ctx, env, p).AnyAllows("<") {
		return nil
	}
	a, b, c, d := token(), token(), token(), token()
	screen, err := send(ctx, env, p, setEcho(a, b)+esiRemove(c, d)+unknownDirective)
	if err != nil {
		return nil
	}
	body := screen.Body
	ssiJoined := bytes.Contains(body, []byte(a+b))
	esiJoined := bytes.Contains(body, []byte(c+d))
	ssiErr := ssiError.Match(body)
	if !ssiJoined && !esiJoined && !ssiErr {
		return nil
	}
	var out []finding.Finding
	if ssiJoined || ssiErr {
		if f := confirmSSI(ctx, env, p); f != nil {
			out = append(out, *f)
		}
	}
	if esiJoined {
		if f := confirmESI(ctx, env, p); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func newFinding(p inject.Point, rule, technique, payload, highlight string, conf finding.Confidence, ex *httpx.Exchange) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	ev.Data = map[string]string{"technique": technique}
	return &finding.Finding{
		RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
		Evidence: ev,
	}
}

// confirmSSI: set and echo again, with new markers; failing that (IIS has
// no set), the unknown directive's error text, which the value alone
// doesn't bring.
func confirmSSI(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	a, b := token(), token()
	payload := setEcho(a, b)
	if ex, err := send(ctx, env, p, payload); err == nil && bytes.Contains(ex.Body, []byte(a+b)) {
		return newFinding(p, ruleSSI, "set and echo", payload, a+b, finding.ConfidenceCertain, ex)
	}
	base, err := send(ctx, env, p, "")
	if err != nil || ssiError.Match(base.Body) {
		return nil
	}
	x, y := token(), token()
	payload = x + unknownDirective + y
	ex, err := send(ctx, env, p, payload)
	if err != nil {
		return nil
	}
	if m := ssiError.Find(ex.Body); m != nil && !bytes.Contains(ex.Body, []byte(unknownDirective)) {
		return newFinding(p, ruleSSI, "error", payload, string(m), finding.ConfidenceFirm, ex)
	}
	return nil
}

// confirmESI: remove again, with new markers.
func confirmESI(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	c, d := token(), token()
	payload := esiRemove(c, d)
	ex, err := send(ctx, env, p, payload)
	if err != nil || !bytes.Contains(ex.Body, []byte(c+d)) {
		return nil
	}
	return newFinding(p, ruleESI, "remove", payload, c+d, finding.ConfidenceCertain, ex)
}
