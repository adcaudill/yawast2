// Package cmdi detects OS command injection.
package cmdi

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	rule        = "inject.cmdi"
	ruleNoShell = "inject.cmdi.no-shell"
)

// Check tests each injection point for OS command injection.
//
// Output-based detection echoes a marker only a shell produces. POSIX
// shells and PowerShell: a prefix and an arithmetic expansion of two random
// numbers (echo yw$((123+456)) prints yw579), so input reflected back, even
// with shell characters stripped (yw123+456, yw123456), never matches.
// Windows cmd: a marker split by its escape character (yw12^ab34), which
// cmd joins; since stripping the caret joins it too, a marker that follows
// the word echo in the response (the payload reflected) doesn't count. A
// variant without spaces (${IFS}) reaches commands that filter them. Blind
// injection is detected at the intrusive level with sleep-based timing.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.cmdi",
		Name: "OS command injection",
		Description: "Injects shell command separators and substitutions with an echo marker that only " +
			"appears if executed, and, at the intrusive level, time delays for blind injection.",
		Phase:         engine.PhaseActive,
		Priority:      1,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation, {Level: engine.Intrusive, Adds: "Commands that wait (sleep, ping), for blind injection."}},
		Tags:          []string{"injection", "cmdi"},
		Rules:         []string{rule, ruleNoShell},
	}
}

// wrapper places a command after the original value (or, for the open-*
// wrappers, in place of it). {c} is the command.
type wrapper struct{ name, tmpl string }

// replaces reports whether w's payload replaces the value rather than
// follows it.
func (w wrapper) replaces() bool {
	return strings.HasPrefix(w.name, "open-") || w.name == proxyCommand.name
}

// proxyCommand is a host name that ends with an option for the rsh or ssh
// a client starts to reach it: PHP's imap_open puts the host in the
// mailbox and runs rsh with it, so -oProxyCommand runs a command
// (CVE-2018-19518). The brace closes imap_open's {host...} mailbox; the
// command's spaces are tabs (the option's value can't hold a space).
var proxyCommand = wrapper{"ssh-proxycommand", "x -oProxyCommand={c}}"}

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
	// In place of the value: a file name opened by Ruby's Kernel#open
	// (Net::FTP's getbinaryfile, CVE-2017-17405) or Perl's two-argument
	// open runs a command when it starts with |.
	{"open-pipe", "|{c}"},
	// The value is the whole command: run by a shell, or split into words
	// and run without one (Java's Runtime.exec), where separators are only
	// more words.
	{"open-command", "{c}"},
}

// commonWrapper reports whether w is one of those that between them reach
// the usual contexts (bare, single-quoted, double-quoted), which an address
// that refuses every value gets alone.
func commonWrapper(w wrapper) bool {
	switch w.name {
	case "semicolon", "substitution", "quote-semicolon", "win-and", "powershell-semicolon":
		return true // $(...) runs inside double quotes too
	}
	return false
}

// noSpaceWrappers run the command with ${IFS} for spaces, for inputs that
// filter or split on them (POSIX shells).
var noSpaceWrappers = []wrapper{
	{"semicolon-ifs", ";{c}"},
	{"pipe-ifs", "|{c}"},
}

// powershellWrappers are tried on Windows: PowerShell separates commands
// with ";" and expands $((a+b)) like a POSIX shell.
var powershellWrappers = []wrapper{
	{"powershell-semicolon", ";{c}"},
}

var windowsWrappers = []wrapper{
	{"win-and", "&{c}"},
	{"win-pipe", "|{c}"},
	{"win-or", "||{c}"},
	{"open-win-command", "cmd /c {c}"},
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
	shellsOnce := sync.OnceValue(func() shells { return shellsFor(env) }) // which it notes, with points to test
	short := facts.Shorten(env)
	defer short.Note()
	return facts.TestPoints(ctx, env, func(ctx context.Context, p inject.Point) {
		if !env.AllowsPoint(p) {
			return
		}
		sh := shellsOnce()
		few := short.Is(ctx, p)
		if f := outputBased(ctx, env, p, sh, few); f != nil {
			env.Emit(*f)
			return
		}
		// A shell command the server can't run, its image having no shell:
		// the delay and the lookup can't show anything, and aren't sent.
		if f := noShell(ctx, env, p); f != nil {
			env.Emit(*f)
			return
		}
		// Out of band (--oob): reported when the target looks the host up,
		// whenever that is.
		oobBased(ctx, env, p, sh)
		if env.Allows(engine.Intrusive) {
			f := timeBased(ctx, env, p, sh, false, few)
			// The parameter as an array: a sanitizer written for strings
			// that walks its input by index passes an array's element
			// whole (systeminformation before 5.3.1, CVE-2021-21315).
			if f == nil && !few && arrayable(p) {
				f = timeBased(ctx, env, p, sh, true, false)
			}
			if f != nil {
				env.Emit(*f)
			}
		}
	})
}

func send(ctx context.Context, env *engine.Env, p inject.Point, w wrapper, payload string) (*httpx.Exchange, error) {
	return sendAs(ctx, env, p, w, payload, false)
}

// sendAs is send, with the parameter as an array when array is set.
func sendAs(ctx context.Context, env *engine.Env, p inject.Point, w wrapper, payload string, array bool) (*httpx.Exchange, error) {
	mode := inject.Append
	if w.replaces() {
		mode = inject.Replace
	}
	build := p.Build
	if array {
		build = p.AsArray
	}
	req, err := build(ctx, payload, mode)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

// arrayable reports whether p can be sent as an array: a query or form
// parameter (name[]), or a JSON field.
func arrayable(p inject.Point) bool {
	return p.Location == inject.LocQuery || p.Location == inject.LocForm || p.Location == inject.LocJSON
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

// shellMissing matches a runtime's error for a shell it can't start: an
// image without one (Chainguard's, distroless, scratch). "sh: not found"
// isn't among them: that's a shell, missing a command.
var shellMissing = regexp.MustCompile(`spawn /bin/(?:ba)?sh ENOENT|No such file or directory: '/bin/(?:ba)?sh'|` +
	`fork/exec /bin/(?:ba)?sh: no such file or directory|exec: "(?:ba)?sh": executable file not found|` +
	`Cannot run program "(?:/bin/)?(?:ba)?sh"`)

// noShell appends ";yw<marker>" to p's value and looks for a runtime's
// error for a shell it couldn't start: the page runs a shell command, and
// the server has no shell to run it. The marker echoed with its ";" (Node's
// error carries the command line: spawnargs, cmd) shows the input went into
// the command as sent, firm; the error alone shows only that the request
// runs a shell command, tentative. Nothing runs either way; on an image
// with a shell, the same code runs what it's sent.
func noShell(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	marker := "yw" + strings.ToLower(inject.Letters(10))
	payload := ";" + marker
	ex, err := send(ctx, env, p, wrapper{name: "no-shell"}, payload)
	if err != nil {
		return nil
	}
	m := shellMissing.Find(ex.Body)
	if m == nil {
		return nil
	}
	conf, shown := finding.ConfidenceTentative, "the request ran a shell command the server couldn't start (no shell in its image)"
	if bytes.Contains(ex.Body, []byte(payload)) {
		conf = finding.ConfidenceFirm
		shown = "the error for the shell the server couldn't start names the command line, with the input in it as sent " +
			"(\";" + marker + "\"): the input is put in a shell command"
	}
	f := newFinding(p, ex, payload, string(m), conf, map[string]string{"shown": shown,
		"impact": "nothing runs while the image has no shell; on one with a shell (a base image changed, a debug image), " +
			"the same code runs what it's sent"})
	f.RuleID = ruleNoShell
	return f
}

// shellKind says which command an output-based payload runs.
type shellKind int

const (
	posixShell shellKind = iota // and PowerShell
	posixNoSpace
	cmdShell
	noShellNeeded // a command that works out its marker itself
)

// echoCommand returns a command that prints a marker only a shell
// produces, and the marker. With minus it is a difference, not a sum: a "+"
// in a header or a cookie becomes a space where the application URL-decodes
// it.
func echoCommand(k shellKind, minus bool) (cmd, marker string) {
	if k == cmdShell {
		a, b := inject.Token(6), inject.Letters(6)
		return "echo " + a + "^" + b, a + b
	}
	if k == noShellNeeded {
		x, y := inject.Number(600000000, 999999999), inject.Number(100000000, 499999999)
		return "expr " + strconv.Itoa(x) + " - " + strconv.Itoa(y), strconv.Itoa(x - y)
	}
	prefix := "yw" + strings.ToLower(inject.Letters(4))
	x, y, op := inject.Number(600000, 999999), inject.Number(100000, 499999), "+"
	result := x + y
	if minus {
		op, result = "-", x-y
	}
	cmd = "echo " + prefix + "$((" + strconv.Itoa(x) + op + strconv.Itoa(y) + "))"
	if k == posixNoSpace {
		cmd = strings.ReplaceAll(cmd, " ", "${IFS}")
	}
	return cmd, prefix + strconv.Itoa(result)
}

// echoed matches the word echo, then up to a few characters (spaces, or
// what's left of stripped ones), before a position: the payload reflected
// back, not run.
var echoed = regexp.MustCompile(`(?i)echo[^a-z0-9]{0,8}$`)

// shellOutput reports whether body holds the marker as a command's output:
// some occurrence not preceded by the word echo.
func shellOutput(body []byte, marker string) bool {
	m := []byte(marker)
	for off := 0; ; {
		i := bytes.Index(body[off:], m)
		if i < 0 {
			return false
		}
		at := off + i
		if !echoed.Match(body[max(0, at-16):at]) {
			return true
		}
		off = at + len(m)
	}
}

func outputBased(ctx context.Context, env *engine.Env, p inject.Point, sh shells, few bool) *finding.Finding {
	try := func(w wrapper, k shellKind) (*httpx.Exchange, string, string, bool) {
		if w.name == "open-command" {
			k = noShellNeeded
		}
		cmd, marker := echoCommand(k, p.Location == inject.LocHeader || p.Location == inject.LocCookie)
		payload := strings.ReplaceAll(w.tmpl, "{c}", cmd)
		ex, err := send(ctx, env, p, w, payload)
		if err != nil {
			return nil, "", "", false
		}
		return ex, payload, marker, shellOutput(ex.Body, marker)
	}
	type set struct {
		shell    string
		kind     shellKind
		wrappers []wrapper
	}
	var sets []set
	if sh.posix {
		sets = append(sets, set{"posix", posixShell, posixWrappers}, set{"posix", posixNoSpace, noSpaceWrappers})
	}
	if sh.windows {
		sets = append(sets, set{"windows", cmdShell, windowsWrappers})
		if !sh.posix {
			sets = append(sets, set{"powershell", posixShell, powershellWrappers})
		}
	}
	probe := facts.Survival(ctx, env, p)
	for _, st := range sets {
		for _, w := range st.wrappers {
			if separatorRemoved(probe, w.tmpl) || (few && !commonWrapper(w)) {
				continue
			}
			ex, payload, marker, ok := try(w, st.kind)
			if !ok {
				continue
			}
			// Confirm with a fresh marker.
			if _, _, _, again := try(w, st.kind); !again {
				continue
			}
			return newFinding(p, ex, payload, marker, finding.ConfidenceCertain,
				map[string]string{"technique": "output-based", "separator": w.name, "shell": st.shell})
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
	{posixWrappers[10], "sleep {d}"},
	{posixWrappers[11], "sleep {d}"},
	// ping -n N waits about N-1 seconds; {d1} is seconds+1.
	{windowsWrappers[0], "ping -n {d1} 127.0.0.1"},
	{wrapper{"open-win-command", "{c}"}, "ping -n {d1} 127.0.0.1"},
	{proxyCommand, "sleep\t{d}"},
}

func timeBased(ctx context.Context, env *engine.Env, p inject.Point, sh shells, array, few bool) *finding.Finding {
	probe := facts.Survival(ctx, env, p)
	for _, tw := range timeWrappers {
		if windows := strings.HasPrefix(tw.cmd, "ping -n"); (windows && !sh.windows) || (!windows && !sh.posix) {
			continue
		}
		// The probe saw the string's filtering, not the array's.
		if !array && separatorRemoved(probe, tw.tmpl) {
			continue
		}
		if few && !commonWrapper(tw.wrapper) {
			continue
		}
		var first *httpx.Exchange
		var firstPayload string
		probe := func(ctx context.Context, secs int) (time.Duration, error) {
			cmd := strings.NewReplacer("{d}", strconv.Itoa(secs), "{d1}", strconv.Itoa(secs+1)).Replace(tw.cmd)
			payload := strings.ReplaceAll(tw.tmpl, "{c}", cmd)
			ex, err := sendAs(ctx, env, p, tw.wrapper, payload, array)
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
		data := map[string]string{
			"technique": "time-based", "separator": tw.name,
			"delay_s": strconv.Itoa(res.Seconds), "timings": strings.Join(timings, ", "),
		}
		if array {
			data["sent_as"] = "an array (" + p.Name + "[]), which the application's sanitizing passed whole"
		}
		return newFinding(p, first, firstPayload, "", finding.ConfidenceFirm, data)
	}
	return nil
}

// separatorRemoved reports whether the input loses a character a wrapper
// needs (its separator, substitution, or quote: the shared probe showed
// every reflection without it), so its payload can't reach a shell. A
// character whose fate is unknown doesn't count.
func separatorRemoved(probe *facts.Probed, tmpl string) bool {
	for _, c := range []byte(strings.ReplaceAll(tmpl, "{c}", "")) {
		if probe.InputRemoved(c) {
			return true
		}
	}
	return false
}

// oobWrappers are the separators tried out of band, each once: the
// command (nslookup, then ping) runs in a POSIX shell and in cmd.exe alike,
// so a separator both shells take (shared) needs one payload, not one a
// shell.
var oobWrappers = []struct {
	wrapper
	shared bool // cmd.exe takes it too
}{
	{wrapper{"pipe", "|{c}"}, true},
	{wrapper{"and", "&&{c}"}, true},
	{wrapper{"background", "&{c}"}, true},
	{wrapper{"semicolon", ";{c}"}, false},
	{wrapper{"newline", "\n{c}"}, false},
	{wrapper{"substitution", "$({c})"}, false},
	{wrapper{"backtick", "`{c}`"}, false},
	{wrapper{"quote-semicolon", "';{c};'"}, false},
	{wrapper{"dquote-semicolon", `";{c};"`}, false},
	{wrapper{"open-pipe", "|{c}"}, false},
	// imap_open runs rsh (ssh) and answers without waiting for the
	// command, so a delay isn't seen: a lookup is.
	{proxyCommand, false},
}

// oobBased runs a lookup of an out-of-band host through each separator,
// one host a separator: a blind injection (nothing shown, nothing timed)
// makes the server look it up, and the finding names the separator.
// Without an out-of-band session, nothing is sent.
func oobBased(ctx context.Context, env *engine.Env, p inject.Point, sh shells) {
	if env.Settings.OOB == nil {
		return
	}
	probe := facts.Survival(ctx, env, p)
	for _, w := range oobWrappers {
		if ctx.Err() != nil || (!w.shared && !sh.posix) || separatorRemoved(probe, w.tmpl) {
			continue
		}
		sent := &inject.OOBProbe{}
		var payload string
		shell := "posix"
		if w.shared {
			shell = "posix or windows"
		}
		name := w.name
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{
				RuleID: rule, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
				Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"separator": name, "shell": shell}),
			}, true
		})
		if !ok {
			return
		}
		cmd := "nslookup " + host + " || ping -c 1 " + host
		if w.name == proxyCommand.name {
			// getent first (glibc's, where neither tool is installed);
			// tabs for spaces, as the option's value can't hold one.
			cmd = strings.ReplaceAll("getent hosts "+host+" || "+cmd, " ", "\t")
		}
		payload = strings.ReplaceAll(w.tmpl, "{c}", cmd)
		if ex, err := send(ctx, env, p, w.wrapper, payload); err == nil {
			sent.Sent(ex)
		}
	}
}
