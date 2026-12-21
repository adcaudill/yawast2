// Package rfi tests inputs that name a file for remote file inclusion: a
// page that includes (runs) the file its parameter names, and also takes a
// URL for it.
package rfi

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.rfi"

// Check sends, to each input that holds a file or a path, a data: URL whose
// content is PHP code reversing a random string, and reports an input whose
// response shows the string the right way round: the page included the URL
// and ran it. A page that only reads the URL and shows it shows the code,
// reversed string and all, not its result; nothing is written anywhere. A
// data: URL is a URL like any other to PHP's include (allow_url_include),
// so an input that takes one takes http:// URLs too: anyone can run code
// of their own on the server.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.rfi",
		Name: "Remote file inclusion",
		Description: "Sends inputs that hold a file or a path a data: URL holding PHP code that reverses a random " +
			"string, and reports one whose response shows the result: the page included the URL and ran it.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "rfi"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	if ex, why := stack.Of(env).Excludes(stack.Language, "php"); ex {
		env.Note("remote file inclusion not tested: its payloads are PHP, which " + why + "; --stack off sends them")
		return nil
	}
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || !inject.LooksLikePath(p) {
			continue
		}
		if f := test(ctx, env, p); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// forms are the forms of the data: URL: plain (a suffix the page adds,
// ".php", lands after the code and is shown as text), and base64 (where
// the input loses < or ?, and nothing is added after it).
var forms = []struct {
	name string
	url  func(code string) string
}{
	{"data URL", func(code string) string { return "data://text/plain," + url.PathEscape(code) }},
	{"data URL (base64)", func(code string) string {
		return "data://text/plain;base64," + base64.StdEncoding.EncodeToString([]byte(code))
	}},
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	req, err := p.Baseline(ctx)
	if err != nil {
		return nil
	}
	base, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	for _, form := range forms {
		if ctx.Err() != nil {
			return nil
		}
		forward := "yw" + strings.ToLower(inject.Letters(12))
		code := "<?php echo strrev('" + reverse(forward) + "'); ?>"
		value := form.url(code)
		req, err := p.Build(ctx, value, inject.Replace)
		if err != nil {
			continue
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		shown := inject.Landing(ctx, env.HTTP, ex)
		if !strings.Contains(string(shown.Body), forward) || strings.Contains(string(base.Body), forward) {
			continue
		}
		ev := shown.Evidence()
		ev.Payload = value
		ev.Highlight = forward
		ev.Data = map[string]string{"technique": form.name, "code": code,
			"how": "the page included the data: URL and ran the PHP in it: the reversed string came back the right way round"}
		return &finding.Finding{
			RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev,
		}
	}
	return nil
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
