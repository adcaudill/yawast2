package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Smuggling{}) }

const ruleSmuggling = "http.smuggling"

// Timing for http.smuggling.
var (
	// smuggleWait is how long a probe waits for an answer; one that takes
	// smuggleSlow or longer (a front end's 504 after its own timeout) is
	// slow; a control must answer within smuggleFast.
	smuggleWait = 12 * time.Second
	smuggleSlow = 4 * time.Second
	smuggleFast = 2 * time.Second
	// smuggleRecovery bounds the wait for the site to answer a plain POST
	// in time again after a slow probe.
	smuggleRecovery = 60 * time.Second
	// smuggleRepeats is how many more times a slow probe must be slow.
	smuggleRepeats = 2
	// maxSmugglePaths bounds the paths probed: the target, then pages of
	// other sections, which a front end may route to other back ends.
	maxSmugglePaths = 3
)

// Smuggling finds HTTP request smuggling: a front end (a load balancer, a
// CDN, a reverse proxy) and the server behind it disagreeing on where a
// request ends, so the rest of one request becomes the start of the next
// on the connection they share, which may be another visitor's.
//
// It uses only the timing technique of PortSwigger's research, which
// never leaves anything on a shared connection. Each probe's body is
// complete as the front end may read it, and too short as the back end
// would read it if they disagree: the back end then waits for the rest,
// and the front end answers late (its timeout), or not at all.
//
//   - CL.TE: Content-Length 4 and a chunked body "1\r\nA\r\nX". A front
//     end reading Content-Length forwards "1\r\nA"; a back end reading
//     chunks waits for the next one. A front end reading chunks rejects
//     the "X" at once, or waits for the end of its line, as a server
//     alone does (Apache): so the same Content-Length with a chunked body
//     complete to its end ("1\r\nA\r\n0\r\n\r\n") must be slow too, as
//     it is only when something cut it at four bytes.
//   - TE.CL: Content-Length 6 and "0\r\n\r\nX". A front end reading chunks
//     forwards "0\r\n\r\n"; a back end reading Content-Length waits for the
//     sixth byte. It is sent only after the CL.TE probe answered in time
//     with the same Transfer-Encoding header: against a CL.TE pair, the
//     "X" would be left on the back end's connection.
//
// Each is tried with Transfer-Encoding as written and in the forms front
// ends and servers have read differently (a vertical tab before the value,
// as HAProxy's legacy mode let through, CVE-2019-18277; tabs, spaces, case,
// a second header, a folded line). A probe is reported when it is slow
// three times, each repeat after the site answers a plain POST in time
// again (a server with one worker stays busy with the request it waited
// on) and after a control with the same headers and a body complete both
// ways (Content-Length 5, "0\r\n\r\n") answers in time: one slow answer
// can be someone else's load.
//
// A front end reading more than the back end (the header name overflow of
// HAProxy's CVE-2021-40346, CL.0) can only be shown by leaving a request on
// the shared connection: it's tried only at the dangerous level
// (smuggleOverflow), with the smuggled request closing the connection.
type Smuggling struct{}

func (Smuggling) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.smuggling",
		Name: "HTTP request smuggling",
		Description: "Sends requests whose Content-Length and Transfer-Encoding (as written, and in forms front ends and " +
			"servers read differently) disagree, timed so a back end that frames them differently from the front end " +
			"waits (CL.TE, then TE.CL), and reports probes slow three times whose controls aren't.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"smuggling", "deployment"},
		Escalates: []engine.Escalation{{Level: engine.Dangerous, Adds: "Smuggles a GET in a POST's body past a header " +
			"name long enough to overflow HAProxy's length field (CVE-2021-40346), and reports the next request " +
			"answered as the smuggled one; the smuggled GET closes the back end's connection."}},
		Rules: []string{ruleSmuggling},
	}
}

// smuggleTE is a form of the Transfer-Encoding header.
type smuggleTE struct{ name, header string }

// smuggleTEs are the forms tried, the plain one first.
var smuggleTEs = []smuggleTE{
	{"as written", "Transfer-Encoding: chunked"},
	{"a vertical tab before the value", "Transfer-Encoding:\x0bchunked"},
	{"a form feed before the value", "Transfer-Encoding:\x0cchunked"},
	{"a tab before the value", "Transfer-Encoding:\tchunked"},
	{"no space before the value", "Transfer-Encoding:chunked"},
	{"a space before the colon", "Transfer-Encoding : chunked"},
	{"a trailing space", "Transfer-Encoding: chunked "},
	{"a trailing tab", "Transfer-Encoding: chunked\t"},
	{"the value capitalized", "Transfer-Encoding: Chunked"},
	{"the name in lowercase", "transfer-encoding: chunked"},
	{"a second, unknown value after it", "Transfer-Encoding: chunked\r\nTransfer-Encoding: x"},
	{"a second header before it", "Transfer-Encoding: x\r\nTransfer-Encoding: chunked"},
	{"identity before chunked", "Transfer-Encoding: identity, chunked"},
	{"the value quoted", `Transfer-Encoding: "chunked"`},
	{"the value on a folded line", "Transfer-Encoding:\r\n chunked"},
	{"a line ending in a bare LF before it", "X-Yw: 1\nTransfer-Encoding: chunked"},
}

// smuggleResult is one probe's outcome.
type smuggleResult struct {
	ex      *httpx.Exchange
	elapsed time.Duration
	timeout bool // no answer within smuggleWait
}

func (r smuggleResult) slow() bool { return r.timeout || r.elapsed >= smuggleSlow }

func (r smuggleResult) describe() string {
	if r.timeout {
		return "no answer within " + smuggleWait.String()
	}
	s := r.elapsed.Round(100 * time.Millisecond).String()
	if r.ex != nil {
		s = strconv.Itoa(r.ex.Response.StatusCode) + " after " + s
	}
	return s
}

func (Smuggling) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	for _, p := range smugglePaths(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := smuggleAt(ctx, env, p); f != nil {
			env.Emit(*f)
			return nil // one front end: one finding
		}
	}
	if !env.Allows(engine.Dangerous) {
		return nil
	}
	for _, p := range smugglePaths(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := smuggleOverflow(ctx, env, p); f != nil {
			env.Emit(*f)
			return nil
		}
	}
	return nil
}

// smugglePaths returns the target's path, then those of pages in other
// sections, as sent in a request line.
func smugglePaths(env *engine.Env) []string {
	out := []string{env.Target.EscapedPath()}
	if out[0] == "" {
		out[0] = "/"
	}
	seen := map[string]bool{strings.SplitN(strings.TrimPrefix(out[0], "/"), "/", 2)[0]: true}
	held := &facts.Held{}
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if len(out) == maxSmugglePaths {
			break
		}
		if !sameHost(env.Target, u) || ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 {
			continue
		}
		top := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)[0]
		if seen[top] || held.Hold(env, http.MethodPost, u.Path, inject.HazardOf(http.MethodPost, u, inject.Signals{})) {
			continue
		}
		seen[top] = true
		out = append(out, u.EscapedPath())
	}
	held.Note(env, "were not sent request smuggling probes")
	return out
}

// smuggleSend sends a POST to path with the extra header lines and body,
// framed by Content-Length cl, and times the answer.
func smuggleSend(ctx context.Context, env *engine.Env, path, te string, cl int, body string) smuggleResult {
	host := env.Target.Host
	var b strings.Builder
	b.WriteString("POST " + path + " HTTP/1.1\r\n")
	b.WriteString("Host: " + host + "\r\n")
	b.WriteString("User-Agent: " + env.HTTP.UserAgent() + "\r\n")
	b.WriteString("Accept: */*\r\n")
	b.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
	b.WriteString("Content-Length: " + strconv.Itoa(cl) + "\r\n")
	b.WriteString(te + "\r\n")
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(body)
	u := &url.URL{Scheme: env.Target.Scheme, Host: host, Path: path}
	req := &http.Request{Method: http.MethodPost, URL: u, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Length": {strconv.Itoa(cl)}, "Content-Type": {"application/x-www-form-urlencoded"}}}
	start := time.Now()
	ex, err := env.HTTP.SendRawWithin(ctx, env.Target, []byte(b.String()), req, smuggleWait)
	res := smuggleResult{ex: ex, elapsed: time.Since(start)}
	if err != nil {
		var ne interface{ Timeout() bool }
		res.timeout = errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
		if !res.timeout {
			res.elapsed = 0 // refused or closed: an answer, not a wait
		}
	}
	env.Log.Debug("smuggling probe", "path", path, "te", strconv.Quote(te), "cl", cl, "body", strconv.Quote(body), "answer", res.describe())
	if ex != nil {
		ex.RequestBody = []byte(body)
		// The evidence's headers, as sent (the raw lines are in its payload).
		h := req.Header.Clone()
		if name, value, ok := strings.Cut(te, ":"); ok {
			h[name] = []string{value}
		}
		ex.Request.Header = h
	}
	return res
}

// smuggleAt probes path with each form of Transfer-Encoding.
func smuggleAt(ctx context.Context, env *engine.Env, path string) *finding.Finding {
	// The site must answer a plain POST in time, or timing says nothing.
	if base := smuggleBaseline(ctx, env, path); base.slow() {
		env.Note("request smuggling was not tested on " + path + ": a plain POST took " + base.describe())
		return nil
	}
	for _, v := range smuggleTEs {
		if ctx.Err() != nil {
			return nil
		}
		clte := smuggleSend(ctx, env, path, v.header, 4, "1\r\nA\r\nX")
		if clte.slow() {
			f, ok := smuggleConfirm(ctx, env, path, v, "CL.TE", 4, "1\r\nA\r\nX", clte)
			if f != nil || !ok {
				return f
			}
			continue // slow but unconfirmed: TE.CL isn't safe after it
		}
		tecl := smuggleSend(ctx, env, path, v.header, 6, "0\r\n\r\nX")
		if tecl.slow() {
			f, ok := smuggleConfirm(ctx, env, path, v, "TE.CL", 6, "0\r\n\r\nX", tecl)
			if f != nil || !ok {
				return f
			}
		}
	}
	return nil
}

// smuggleBaseline sends a plain POST.
func smuggleBaseline(ctx context.Context, env *engine.Env, path string) smuggleResult {
	return smuggleSend(ctx, env, path, "X-Yw: 1", 5, "x=yw1")
}

// smuggleRecover waits for the site to answer a plain POST in time again
// after a slow probe: a server with few workers stays busy with the
// request it waits on until its own timeout, and everything sent before
// then is slow too, whatever it is. It reports false when the site
// doesn't recover within smuggleRecovery.
func smuggleRecover(ctx context.Context, env *engine.Env, path string) bool {
	deadline := time.Now().Add(smuggleRecovery)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if !smuggleBaseline(ctx, env, path).slow() {
			return true
		}
		select {
		case <-ctx.Done():
		case <-time.After(smuggleFast):
		}
	}
	env.Note("request smuggling testing stopped on " + path + ": after a slow probe, a plain POST was still slow " +
		smuggleRecovery.String() + " later")
	return false
}

// smuggleConfirm waits for the site to recover from a slow probe, sends
// its control (the same headers, a body complete both ways), which must
// answer in time, and repeats the probe, which must be slow again. ok is
// false when the site didn't recover: testing should stop.
func smuggleConfirm(ctx context.Context, env *engine.Env, path string, v smuggleTE, kind string, cl int, body string, first smuggleResult) (f *finding.Finding, ok bool) {
	if !smuggleRecover(ctx, env, path) {
		return nil, false
	}
	// CL.TE: a server alone that reads chunks waits on "X" too, for the
	// end of its line (Apache does). The same Content-Length with a
	// chunked body complete to its end tells them apart: a server alone
	// reads it all (or, reading Content-Length, its four bytes) and
	// answers; only a front end that sent the four bytes on leaves the
	// server behind it waiting. What it doesn't send stays on this
	// scan's own connection to it, not on one it shares.
	// First, before the probe is repeated: a server alone is the common
	// case, and the probe costs smuggleWait each time.
	// Twice: right after a probe that waited, a server alone can be slow
	// to answer the next request too (Apache, behind nothing, took five
	// seconds once and none the second time).
	var whole smuggleResult
	if kind == "CL.TE" {
		for range 2 {
			whole = smuggleSend(ctx, env, path, v.header, cl, "1\r\nA\r\n0\r\n\r\n")
			if !whole.slow() {
				return nil, smuggleRecover(ctx, env, path)
			}
			if !smuggleRecover(ctx, env, path) {
				return nil, false
			}
		}
	}
	// Twice more, each after a control that answers in time: one slow
	// answer can be someone else's load.
	var control, again smuggleResult
	var repeats []string
	for range smuggleRepeats {
		control = smuggleSend(ctx, env, path, v.header, 5, "0\r\n\r\n")
		if control.slow() {
			return nil, smuggleRecover(ctx, env, path) // the headers alone are slow
		}
		again = smuggleSend(ctx, env, path, v.header, cl, body)
		if !again.slow() {
			return nil, true
		}
		repeats = append(repeats, again.describe())
		if !smuggleRecover(ctx, env, path) {
			return nil, false
		}
	}
	recovered := true
	ex := again.ex
	if ex == nil {
		ex = first.ex
	}
	if ex == nil {
		ex = control.ex // the probe got no answer at all: evidence of the request, with the control's answer
	}
	var ev finding.Evidence
	if ex != nil {
		ev = ex.Evidence()
	}
	ev.Payload = "Content-Length: " + strconv.Itoa(cl) + "\r\n" + v.header + "\r\n\r\n" + body
	front, back := "Content-Length", "Transfer-Encoding"
	if kind == "TE.CL" {
		front, back = back, front
	}
	ev.Data = map[string]string{"type": kind, "transfer_encoding": v.name, "header": strconv.Quote(v.header),
		"probe": first.describe() + ", then " + strings.Join(repeats, ", then "), "control": control.describe(),
		"shown": "the front end framed the request by " + front + " and the server behind it by " + back +
			": the server waited for the rest of a body the front end had already sent (" + kind + ")"}
	if control.ex != nil {
		ev.Related = []finding.Exchange{control.ex.Exchange("The control: the same headers, a body complete either way")}
	}
	if kind == "CL.TE" {
		ev.Data["whole_chunked_body"] = whole.describe() // cut short by the front end, so slow too
	}
	return &finding.Finding{RuleID: ruleSmuggling, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: path}).String(), Method: http.MethodPost},
		Key:      kind, Evidence: ev}, recovered
}
