// Package cmdi detects OS command injection.
package cmdi

import (
	"bytes"
	"context"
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

const rule = "inject.cmdi"

// Check tests each injection point for OS command injection.
//
// Output-based detection runs an echo of a marker split by shell quoting
// (POSIX: yw12”ab34, Windows cmd: yw12^ab34). The shell joins the pieces, so
// the joined marker can only appear in the response if a shell executed it,
// never through plain reflection of the input. Blind injection is detected at
// the intrusive level with sleep-based timing.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.cmdi",
		Name: "OS command injection",
		Description: "Injects shell command separators and substitutions with an echo marker that only " +
			"appears if executed, and, at the intrusive level, time delays for blind injection.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"injection", "cmdi"},
		Rules:         []string{rule},
	}
}

// wrapper places a command after the original value. {c} is the command.
type wrapper struct{ name, tmpl string }

var posixWrappers = []wrapper{
	{"semicolon", ";{c}"},
	{"pipe", "|{c}"},
	{"and", "&&{c}"},
	{"or", "||{c}"},
	{"background", "&{c}"},
	{"newline", "\n{c}"},
	{"substitution", "$({c})"},
	{"backtick", "`{c}`"},
	// Closing a quoted argument first.
	{"quote-semicolon", "';{c};'"},
	{"dquote-semicolon", `";{c};"`},
}

var windowsWrappers = []wrapper{
	{"win-and", "&{c}"},
	{"win-pipe", "|{c}"},
	{"win-or", "||{c}"},
}

// shells says which shells' payloads to send: both, unless the identified
// stack rules one out (a Windows server needs no POSIX payloads, and the
// reverse).
type shells struct{ posix, windows bool }

func shellsFor(env *engine.Env) shells {
	sh := shells{posix: true, windows: true}
	profile := stack.Of(env)
	if ex, why := profile.Excludes(stack.OS, "windows"); ex {
		sh.windows = false
		env.Note("skipped Windows shell payloads, which cannot apply to this stack: " + why + "; --stack off sends them")
	}
	if ex, why := profile.Excludes(stack.OS, "unix"); ex {
		sh.posix = false
		env.Note("skipped POSIX shell payloads, which cannot apply to this stack: " + why + "; --stack off sends them")
	}
	return sh
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	var sh *shells
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		if sh == nil {
			s := shellsFor(env)
			sh = &s
		}
		if f := outputBased(ctx, env, p, *sh); f != nil {
			env.Emit(*f)
			continue
		}
		if env.Allows(engine.Intrusive) {
			if f := timeBased(ctx, env, p, *sh); f != nil {
				env.Emit(*f)
			}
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

func newFinding(p inject.Point, ex *httpx.Exchange, payload, highlight string, conf finding.Confidence, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	ev.Data = data
	return &finding.Finding{
		RuleID:     rule,
		Confidence: conf,
		Location: finding.Location{
			URL:         p.URL.String(),
			Method:      p.Method,
			Parameter:   p.Name,
			ParameterIn: string(p.Location),
		},
		Evidence: ev,
	}
}

// echoCommand returns a command that prints the joined marker, and the marker.
func echoCommand(windows bool) (cmd, marker string) {
	a, b := inject.Token(6), inject.Letters(6)
	if windows {
		return "echo " + a + "^" + b, a + b
	}
	return "echo " + a + "''" + b, a + b
}

func outputBased(ctx context.Context, env *engine.Env, p inject.Point, sh shells) *finding.Finding {
	try := func(w wrapper, windows bool) (*httpx.Exchange, string, string, bool) {
		cmd, marker := echoCommand(windows)
		payload := strings.ReplaceAll(w.tmpl, "{c}", cmd)
		ex, err := send(ctx, env, p, payload)
		if err != nil {
			return nil, "", "", false
		}
		return ex, payload, marker, bytes.Contains(ex.Body, []byte(marker))
	}
	for _, set := range []struct {
		windows  bool
		wrappers []wrapper
	}{{false, posixWrappers}, {true, windowsWrappers}} {
		if (set.windows && !sh.windows) || (!set.windows && !sh.posix) {
			continue
		}
		for _, w := range set.wrappers {
			ex, payload, marker, ok := try(w, set.windows)
			if !ok {
				continue
			}
			// Confirm with a fresh marker.
			if _, _, _, again := try(w, set.windows); !again {
				continue
			}
			os := "posix"
			if set.windows {
				os = "windows"
			}
			return newFinding(p, ex, payload, marker, finding.ConfidenceCertain,
				map[string]string{"technique": "output-based", "separator": w.name, "shell": os})
		}
	}
	return nil
}

var timeWrappers = []struct {
	wrapper
	cmd string // {d} is seconds
}{
	{posixWrappers[0], "sleep {d}"},
	{posixWrappers[1], "sleep {d}"},
	{posixWrappers[2], "sleep {d}"},
	{posixWrappers[3], "sleep {d}"},
	{posixWrappers[5], "sleep {d}"},
	{posixWrappers[6], "sleep {d}"},
	{posixWrappers[7], "sleep {d}"},
	{posixWrappers[8], "sleep {d}"},
	{posixWrappers[9], "sleep {d}"},
	// ping -n N waits about N-1 seconds; {d1} is seconds+1.
	{windowsWrappers[0], "ping -n {d1} 127.0.0.1"},
}

func timeBased(ctx context.Context, env *engine.Env, p inject.Point, sh shells) *finding.Finding {
	for _, tw := range timeWrappers {
		if windows := strings.HasPrefix(tw.cmd, "ping -n"); (windows && !sh.windows) || (!windows && !sh.posix) {
			continue
		}
		var first *httpx.Exchange
		var firstPayload string
		probe := func(ctx context.Context, secs int) (time.Duration, error) {
			cmd := strings.NewReplacer("{d}", strconv.Itoa(secs), "{d1}", strconv.Itoa(secs+1)).Replace(tw.cmd)
			payload := strings.ReplaceAll(tw.tmpl, "{c}", cmd)
			ex, err := send(ctx, env, p, payload)
			if err != nil {
				return 0, err
			}
			if secs > 0 && first == nil {
				first, firstPayload = ex, payload
			}
			return ex.Duration, nil // excludes rate-limiter waits
		}
		res, ok, err := inject.ConfirmDelay(ctx, env.Settings.TimeDelay, probe)
		if err != nil || !ok {
			continue
		}
		timings := make([]string, len(res.Observed))
		for i, d := range res.Observed {
			timings[i] = d.Round(time.Millisecond).String()
		}
		return newFinding(p, first, firstPayload, "", finding.ConfidenceFirm, map[string]string{
			"technique": "time-based", "separator": tw.name,
			"delay_s": strconv.Itoa(res.Seconds), "timings": strings.Join(timings, ", "),
		})
	}
	return nil
}
