// Package code detects server-side code injection: input that reaches
// eval (or exec, Function, vm, instance_eval) in PHP, JavaScript (Node.js),
// Python, Ruby, or Perl.
package code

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
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.code"

// language is one of the languages code is injected into, in the order
// tried: each one's sleep must not run in the languages after it (Ruby's
// sleep(n).to_s runs in Perl, so Perl goes first): how to reverse a
// string in it (a call that exists in it alone), how to concatenate inside
// a string literal, how to sleep, and the parse errors of its eval.
type language struct {
	name, stack, label string
	// reverse returns an expression evaluating to s reversed.
	reverse func(s string) string
	// concat wraps an expression (a string) to join a string literal
	// delimited by q: q + "." + e + "." + q in PHP.
	concat func(q, e string) string
	// sleep is an expression sleeping n seconds ("" for none: Node.js has
	// no sleep that doesn't stop the whole server), and the statement form
	// where eval runs statements (PHP needs the semicolon).
	sleep func(n int) string
	// toStr makes sleep's result a string, for concatenation.
	toStr func(e string) string
	// empty are two expressions evaluating to "" that only this language
	// parses (an arrow function, a lambda, a block): with the input
	// otherwise unchanged, the page is the same; with a stray ")" added, it
	// isn't. Checked against every other language's interpreter in
	// test/labs/code.
	empty [2]string
	// errors match the language's parse errors for code given to eval:
	// they name the evaluated code (eval()'d code, <string>, (eval 1)).
	errors *regexp.Regexp
	// lookup is an expression that looks a host name up (a DNS query, and
	// nothing else: no command, no file) and evaluates to a string, in a
	// form only this language parses (out of band, --oob).
	lookup func(host string) string
}

var languages = []language{
	{
		name: "php", stack: "php", label: "PHP",
		reverse: func(s string) string { return "strrev('" + s + "')" },
		concat:  func(q, e string) string { return q + "." + e + "." + q },
		// usleep: Perl's sleep(n) runs in PHP's syntax too.
		sleep:  func(n int) string { return "usleep(" + strconv.Itoa(n*1000000) + ")" },
		toStr:  func(e string) string { return e },
		empty:  [2]string{"(fn()=>'')()", "(function(){return '';})()"},
		errors: regexp.MustCompile(`(?:Parse error|ParseError).{0,300}?eval\(\)'d code|eval\(\)'d code on line \d+`),
		// An arrow function: Perl has gethostbyname and . too, but can't
		// parse fn()=>, so nothing of it runs there.
		lookup: func(h string) string { return "(fn()=>gethostbyname('" + h + "'))()" },
	},
	{
		name: "python", stack: "python", label: "Python",
		reverse: func(s string) string { return "'" + s + "'[::-1]" },
		concat:  func(q, e string) string { return q + "+" + e + "+" + q },
		sleep:   func(n int) string { return "__import__('time').sleep(" + strconv.Itoa(n) + ")" },
		toStr:   func(e string) string { return "str(" + e + ")" },
		empty:   [2]string{"(lambda:'')()", "''.join(x for x in '')"},
		errors:  regexp.MustCompile(`(?:SyntaxError|EOL while scanning|unterminated string literal|unexpected EOF while parsing).{0,300}?(?:File "<string>", line \d+|\(<string>, line \d+\))|File "<string>", line \d+[\s\S]{0,300}?SyntaxError`),
		lookup:  func(h string) string { return "__import__('socket').gethostbyname('" + h + "')" },
	},
	{
		name: "perl", stack: "perl", label: "Perl",
		reverse: func(s string) string { return "scalar(reverse('" + s + "'))" },
		concat:  func(q, e string) string { return q + "." + e + "." + q },
		// select's timeout: undef is a keyword in Ruby, and PHP has no
		// select.
		sleep:  func(n int) string { return "select(undef,undef,undef," + strconv.Itoa(n) + ")" },
		toStr:  func(e string) string { return e },
		empty:  [2]string{"sub{''}->()", "do{''}"},
		errors: regexp.MustCompile(`(?:syntax error|Can't find string terminator).{0,200}? at \(eval \d+\) line \d+`),
		// scalar(): PHP has gethostbyname too, but no scalar.
		lookup: func(h string) string { return "scalar(gethostbyname('" + h + "'))" },
	},
	{
		name: "ruby", stack: "ruby", label: "Ruby",
		reverse: func(s string) string { return "'" + s + "'.reverse" },
		concat:  func(q, e string) string { return q + "+" + e + "+" + q },
		// Kernel.sleep: a bare sleep(n) is also MySQL's SLEEP, which a SQL
		// injection would run.
		sleep:  func(n int) string { return "Kernel.sleep(" + strconv.Itoa(n) + ")" },
		toStr:  func(e string) string { return e + ".to_s" },
		empty:  [2]string{"->(){''}.()", "[].map{|x|x}.join"},
		errors: regexp.MustCompile(`\(eval(?: at [^)]{1,200})?\):\d+: (?:syntax error|unterminated string)|\(eval\):\d+: syntax error`),
		// Resolv: Ruby's own resolver, which needs no extension.
		lookup: func(h string) string { return "(require('resolv');Resolv.getaddress('" + h + "'))" },
	},
	{
		name: "node", stack: "node", label: "JavaScript (Node.js)",
		reverse: func(s string) string { return "Array.from('" + s + "').reverse().join('')" },
		concat:  func(q, e string) string { return q + "+" + e + "+" + q },
		// The stack names the evaluated code before (vm) or after (eval)
		// the error.
		empty: [2]string{"(()=>'')()", "[].map(x=>x).join('')"},
		// Or a JavaScript parser a sandbox evaluates with (esprima's "Line 1:
		// Unexpected token", acorn's "(1:0)") in a stack naming the sandbox:
		// notevil (Juice Shop's B2B orders), static-eval, safe-eval, vm2.
		errors: regexp.MustCompile(`(?:evalmachine\.<anonymous>:\d+[\s\S]{0,400}?SyntaxError: ` + nodeSyntax + `)|` +
			`(?:SyntaxError: ` + nodeSyntax + `[\s\S]{0,400}?(?:evalmachine\.<anonymous>|at eval \(|at new Function|<anonymous>:\d+:\d+))|` +
			`(?:(?:Error: Line \d+: Unexpected (?:token|end of input|string)|SyntaxError: (?:Unterminated string constant|Unexpected token) \(\d+:\d+\))` +
			`[\s\S]{0,400}?node_modules/(?:notevil|static-eval|safe-eval|vm2|esprima|acorn)/)`),
		// eval in an ES module, or a CommonJS one, has no require of its
		// own: process has.
		lookup: func(h string) string {
			return "String((process.getBuiltinModule?process.getBuiltinModule('dns'):process.mainModule.require('dns')).lookup('" + h + "',()=>{}))"
		},
	},
}

// nodeSyntax are V8's messages for an unterminated string.
const nodeSyntax = `(?:Invalid or unexpected token|Unexpected end of input|Unterminated string constant|missing \) after argument list)`

// htmlTags are stripped before errors are matched: PHP's are in <b>.
var htmlTags = regexp.MustCompile(`<[^>]{0,200}>`)

// contexts are where input lands in the evaluated code: the whole of it (a
// calculator's eval(expr)), or inside a string literal of it.
var contexts = []struct{ name, quote string }{
	{"whole value", ""},
	{"single-quoted string", "'"},
	{"double-quoted string", `"`},
}

// Check sends, in each language, an expression that reverses a random
// string, as the whole value and joined into string literals: the string
// the right way round, which the payload doesn't contain, only that
// language computes (strrev, [::-1], .reverse, scalar reverse,
// Array.from). Then the languages' eval parse errors, and (intrusive) a
// sleep. Languages the stack rules out are skipped.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.code",
		Name: "Server-side code injection",
		Description: "Sends, for PHP, Node.js, Python, Ruby, and Perl, an expression that only that language computes " +
			"(reversing a random string), as the whole value and inside string literals; then their eval parse " +
			"errors, (intrusive) a sleep, and with --oob a lookup of an out-of-band host, for code evaluated where nothing shows.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation, {Level: engine.Intrusive, Adds: "Payloads that make the interpreter wait, for blind injection."}},
		Tags:          []string{"injection", "code"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	profile := stack.Of(env)
	var langs []language
	var skipped []string
	why := ""
	for _, l := range languages {
		if ex, w := profile.Excludes(stack.Language, l.stack); ex {
			skipped = append(skipped, l.label)
			if why == "" {
				why = w
			}
			continue
		}
		langs = append(langs, l)
	}
	if len(skipped) > 0 {
		env.Note("skipped " + strings.Join(skipped, ", ") + " payloads: " + why + "; --stack off sends them")
	}
	if len(langs) == 0 {
		return nil
	}
	// The syntax test infers code from a page that changes when a ")"
	// breaks an expression, which an input's validator does as well
	// (Gitea's branch names): it's tried only in a language the stack
	// doesn't firmly show to be another (Gitea is Go).
	inferable := map[string]bool{}
	for _, l := range langs {
		inferable[l.name] = true
		for _, v := range profile.Values(stack.Language) {
			if v.Confidence >= stack.Firm && v.Name != l.stack && !profile.Has(stack.Language, l.stack, stack.Tentative) {
				inferable[l.name] = false
			}
		}
	}
	short := facts.Shorten(env)
	defer short.Note()
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		t := &tester{env: env, p: p, langs: langs, inferable: inferable, short: short.Is(ctx, p)}
		if f := t.run(ctx); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

type tester struct {
	env   *engine.Env
	p     inject.Point
	langs []language
	probe *facts.Probed
	short bool // the address refuses every value: no comparing answers there
	// inferable: the languages the syntax test may infer (see Run).
	inferable map[string]bool
}

func (t *tester) send(ctx context.Context, payload string, mode inject.Mode) (*httpx.Exchange, error) {
	req, err := t.p.Build(ctx, payload, mode)
	if err != nil {
		return nil, err
	}
	return t.env.HTTP.Do(req)
}

// sendShown is send, judged on the page a form's redirect leads to (see
// inject.Landing): for techniques that look for a value (an evaluated
// result, an error), not those that compare two answers (after a
// redirect, the page shows whatever was saved last).
func (t *tester) sendShown(ctx context.Context, payload string, mode inject.Mode) (*httpx.Exchange, error) {
	ex, err := t.send(ctx, payload, mode)
	if err != nil {
		return nil, err
	}
	return inject.Landing(ctx, t.env.HTTP, ex), nil
}

// wrap places expression e in context c of language l: the payload and how
// it's sent (the whole value replaces the parameter; a string breakout is
// appended to its value, so the literal keeps it).
func wrap(l language, quote, e string) (string, inject.Mode) {
	if quote == "" {
		return e, inject.Replace
	}
	return l.concat(quote, e), inject.Append
}

// quoteRemoved reports whether the input loses a context's quote (the
// shared probe showed every reflection without it): no string breakout
// can reach the code.
func (t *tester) quoteRemoved(quote string) bool {
	return quote != "" && t.probe.InputRemoved(quote[0])
}

func (t *tester) run(ctx context.Context) *finding.Finding {
	t.probe = facts.Survival(ctx, t.env, t.p)
	// Not gated on the value being shown: code evaluated may show only its
	// result (a calculator shows 42 for 6*7, never the input).
	if f := t.evaluated(ctx); f != nil {
		return f
	}
	base, err := t.send(ctx, "", inject.Append)
	if err != nil {
		return nil
	}
	if f := t.errorBased(ctx, base); f != nil {
		return f
	}
	if !t.short {
		if f := t.syntax(ctx, base); f != nil {
			return f
		}
	}
	// Out of band (--oob): reported when the target looks the host up,
	// whenever that is.
	t.oob(ctx)
	if t.env.Allows(engine.Intrusive) && base.Duration < t.env.Settings.TimeDelay/2 {
		return t.delay(ctx)
	}
	return nil
}

// oob sends, in each language and context, an expression that looks up an
// out-of-band host of its own: code evaluated with nothing shown, no error,
// and no time to measure (a background job, a log) still makes the
// server look it up, and the host names the language and the context.
// Without an out-of-band session, nothing is sent.
func (t *tester) oob(ctx context.Context) {
	if t.env.Settings.OOB == nil {
		return
	}
	for _, c := range contexts {
		if t.quoteRemoved(c.quote) {
			continue
		}
		for _, l := range t.langs {
			if ctx.Err() != nil || l.lookup == nil {
				return
			}
			sent := &inject.OOBProbe{}
			var payload string
			lang, context := l, c.name
			host, ok := t.env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
				return finding.Finding{
					RuleID: rule, Confidence: inject.OOBConfidence(is),
					Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name, ParameterIn: string(t.p.Location)},
					Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"language": lang.label, "context": context}),
				}, true
			})
			if !ok {
				return
			}
			var mode inject.Mode
			payload, mode = wrap(l, c.quote, l.lookup(host))
			if ex, err := t.send(ctx, payload, mode); err == nil {
				sent.Sent(ex)
			}
		}
	}
}

func (t *tester) finding(l language, context, technique, payload string, conf finding.Confidence, ex *httpx.Exchange, highlight string, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	if data == nil {
		data = map[string]string{}
	}
	data["language"] = l.label
	data["context"] = context
	data["technique"] = technique
	ev.Data = data
	return &finding.Finding{
		RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name, ParameterIn: string(t.p.Location)},
		Evidence: ev,
	}
}

// marker is a random lowercase string that isn't a palindrome.
func marker() (forward, reversed string) {
	for {
		s := "yw" + strings.ToLower(inject.Letters(10))
		r := []byte(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		if string(r) != s {
			return s, string(r)
		}
	}
}

// evaluated sends each language's reversing expression in each context;
// the forward string in the response, twice (new strings), is that
// language evaluating it.
func (t *tester) evaluated(ctx context.Context) *finding.Finding {
	for _, c := range contexts {
		if t.quoteRemoved(c.quote) {
			continue
		}
		for _, l := range t.langs {
			try := func() (*httpx.Exchange, string, string, bool) {
				fwd, rev := marker()
				payload, mode := wrap(l, c.quote, l.reverse(rev))
				ex, err := t.sendShown(ctx, payload, mode)
				if err != nil {
					return nil, "", "", false
				}
				return ex, payload, fwd, strings.Contains(string(ex.Body), fwd)
			}
			ex, payload, fwd, ok := try()
			if !ok {
				continue
			}
			if _, _, _, again := try(); !again {
				continue
			}
			return t.finding(l, c.name, "evaluation", payload, finding.ConfidenceCertain, ex, fwd, nil)
		}
	}
	return nil
}

// errorBased ends the value with an unterminated string, of either quote:
// a parse error naming evaluated code (PHP's eval()'d code, Python's
// <string>, Ruby's (eval), Perl's (eval 1), Node.js's evalmachine), which
// the value without it doesn't cause.
func (t *tester) errorBased(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	text := func(ex *httpx.Exchange) string {
		return html.UnescapeString(htmlTags.ReplaceAllString(string(ex.Body), " "))
	}
	match := func(s string) (language, string) {
		for _, l := range t.langs {
			if m := l.errors.FindString(s); m != "" {
				return l, m
			}
		}
		return language{}, ""
	}
	if _, m := match(text(base)); m != "" {
		return nil // the page shows such an error anyway
	}
	for _, q := range []string{"'", `"`} {
		ex, err := t.sendShown(ctx, q, inject.Append)
		if err != nil {
			continue
		}
		l, m := match(text(ex))
		if m == "" {
			continue
		}
		// The same value with the quote closed, joined to an empty string
		// in the language's own syntax ('.'' in PHP), parses.
		ctl, err := t.sendShown(ctx, l.concat(q, q+q), inject.Append)
		if err != nil {
			continue
		}
		if _, cm := match(text(ctl)); cm != "" {
			continue
		}
		ctxName := "single-quoted string"
		if q == `"` {
			ctxName = "double-quoted string"
		}
		return t.finding(l, ctxName, "error", q, finding.ConfidenceFirm, ex, m, map[string]string{"error": m})
	}
	// The whole value evaluated (Juice Shop's B2B orderLinesData, a JSON
	// array given to a sandbox): a lone quote is the error, and an empty
	// string literal in its place parses.
	for _, q := range []string{"'", `"`} {
		ex, err := t.sendShown(ctx, q, inject.Replace)
		if err != nil {
			continue
		}
		l, m := match(text(ex))
		if m == "" {
			continue
		}
		ctl, err := t.sendShown(ctx, q+q, inject.Replace)
		if err != nil {
			continue
		}
		if _, cm := match(text(ctl)); cm != "" || ctl.Response.StatusCode >= 500 {
			continue
		}
		return t.finding(l, "whole value", "error", q, finding.ConfidenceFirm, ex, m, map[string]string{"error": m})
	}
	return nil
}

// delay calls each language's sleep in each context, confirmed with two
// delays and controls. Node.js is left out: its only synchronous sleep
// (Atomics.wait) stops the whole server, not one request.
func (t *tester) delay(ctx context.Context) *finding.Finding {
	for _, c := range contexts {
		if t.quoteRemoved(c.quote) {
			continue
		}
		for _, l := range t.langs {
			if l.sleep == nil {
				continue
			}
			var last *httpx.Exchange
			var lastPayload string
			send := func(ctx context.Context, secs int) (time.Duration, error) {
				e := l.sleep(secs)
				if c.quote != "" {
					e = l.toStr(e)
				}
				payload, mode := wrap(l, c.quote, e)
				ex, err := t.send(ctx, payload, mode)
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
			return t.finding(l, c.name, "delay", lastPayload, finding.ConfidenceFirm, last, "",
				map[string]string{"delay_s": strconv.Itoa(res.Seconds)})
		}
	}
	return nil
}

// syntax finds code evaluated in a string literal when nothing it computes
// is shown and no error either: the page as the value leaves it, unless the
// literal is broken. Gated on a lone quote changing the page; then, in
// each language, two expressions only it parses (each evaluating to "")
// must leave the page as it was, and the same with a stray ")" must not.
func (t *tester) syntax(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	b2, err := t.send(ctx, "", inject.Append)
	if err != nil {
		return nil
	}
	cmp := inject.NewComparer(base, b2)
	if !cmp.Same(base, b2) {
		return nil // the page changes by itself
	}
	for _, c := range contexts[1:] {
		if t.quoteRemoved(c.quote) {
			continue
		}
		broken, err := t.send(ctx, c.quote, inject.Append)
		if err != nil || cmp.Same(broken, base, c.quote) {
			continue // a quote changes nothing here
		}
		for _, l := range t.langs {
			if t.inferable != nil && !t.inferable[l.name] {
				continue
			}
			var ok bool
			var payloads []string
			var last *httpx.Exchange
			for _, e := range l.empty {
				valid := l.concat(c.quote, e)
				vex, err := t.send(ctx, valid, inject.Append)
				if ok = err == nil && cmp.Same(vex, base, valid); !ok {
					break
				}
				bad := l.concat(c.quote, e+")")
				bex, err := t.send(ctx, bad, inject.Append)
				if ok = err == nil && !cmp.Same(bex, base, bad); !ok {
					break
				}
				payloads, last = append(payloads, valid), vex
			}
			if !ok {
				continue
			}
			// Again in the other order, broken first, then the original
			// value: a page whose answer alternates with the requests (a
			// form that saves, then has nothing to save: Gitea's file
			// editor) answered valid and broken differently by turn.
			e := l.empty[0]
			valid, bad := l.concat(c.quote, e), l.concat(c.quote, e+")")
			bex, err1 := t.send(ctx, bad, inject.Append)
			vex, err2 := t.send(ctx, valid, inject.Append)
			b3, err3 := t.send(ctx, "", inject.Append)
			if err1 != nil || err2 != nil || err3 != nil || cmp.Same(bex, base, bad) || !cmp.Same(vex, base, valid) || !cmp.Same(b3, base) {
				continue
			}
			f := t.finding(l, c.name, "syntax", payloads[0], finding.ConfidenceFirm, last, "",
				map[string]string{"payloads": strings.Join(payloads, " | ")})
			if f != nil {
				f.Evidence.Diff = inject.DiffLines(vex, bex, valid, bad)
			}
			return f
		}
	}
	return nil
}
