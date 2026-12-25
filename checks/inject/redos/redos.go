// Package redos detects regular expression denial of service: input that
// makes a backtracking regular expression engine take time that grows
// exponentially (or, for the headers frameworks parse, polynomially) with
// its length.
package redos

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.redos"

// Check sends input that backtracking regular expressions handle badly,
// lengthening it a little at a time, validated on Node, Python, Ruby,
// Express, FastAPI, and Rails (test/labs/redos):
//
//   - Parameters (every injection point): a run of letters, of digits, or
//     of backslashes after a quote, ended by a character the pattern can't
//     match ("aaaa…!"), which patterns with a repeated group that can split
//     the run many ways (^(\w+\s?)*$, the OWASP email pattern) try every way
//     of splitting before failing: each character more doubles the time.
//   - A form's Content-Type: a quoted option of backslashes
//     (python-multipart before 0.0.7, CVE-2024-24762, under FastAPI and
//     Starlette).
//   - A form's Content-Type again: a long run of spaces, a character, and a
//     semicolon, which a media type split with /\s*[;,]\s*/ takes quadratic
//     time over (Rack before 3.0.9.1 and 2.2.8.1, CVE-2024-25126).
//   - Accept-Encoding, the same way, on the site's first page: Rack's
//     quality-value parsing (Rack::Deflater) before 2.2.6.4 and 3.0.6.1,
//     CVE-2023-27539.
//   - Accept on the site's first page: a media type, a long run of spaces,
//     a character, and a semicolon (Rails 7.1 before 7.1.3.1,
//     CVE-2024-26142).
//   - Forwarded on the first page: "for=a", a long run of spaces, then
//     "x;" (Rack 3.0 before 3.0.9.1, CVE-2024-26146).
//   - Authorization on a page asking for a token (401, WWW-Authenticate:
//     Token): "Token a", a long run of spaces, then "x," (Rails,
//     CVE-2024-47887).
//   - The query string of the first page: a long run of letters without
//     an "=", then "&=x" (Rails's logged parameter filtering,
//     CVE-2024-41128).
//   - Cookie on the first page: a quoted value of escaped backslashes
//     (Python's http.cookies, CVE-2024-7592; Tornado, CVE-2024-52804).
//   - X-Forwarded-Host on a page that sets a cookie, at the dangerous level:
//     a long run of letters, then ".." (Rails before 6.1.7.1 and 7.0.4.1,
//     CVE-2023-22792).
//   - Range on a static file the site links to: a long run of digits, then
//     "x-" (Rack before 2.2.6.2 and 3.0.4.1, CVE-2022-44570).
//   - If-None-Match on a page with an ETag: a long run of spaces between
//     two characters, which a header split with /\s*,\s*/ takes quadratic
//     time over (Rails before 7.0.4.1 on Ruby before 3.2, CVE-2023-22795;
//     Express before 4.15.5, CVE-2017-16119).
//
// The check runs in its own phase, after the other active checks, so its
// slow responses can't disturb their timing (or theirs, its). Each step is
// chosen to keep the slowest response near a second: the
// input stops growing once the server takes a few hundred milliseconds
// longer than for a same-length control. A finding needs at least three
// lengths each slower than the last, growing as backtracking does
// (exponentially, or for headers at least quadratically, as the length
// doubles), a control of the same length that stays fast, and the slowest
// input slow again when repeated. Engines that don't backtrack this way
// (Go's RE2, Java since 9, Ruby since 3.2, PHP's backtrack limit) show no
// growth, and aren't reported.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.redos",
		Name: "Regular expression denial of service",
		Description: "Sends input that backtracking regular expressions take exponential time over, a little " +
			"longer each time, to each parameter, a form's Content-Type, and If-None-Match, and reports " +
			"response times that grow with the length while a same-length control stays fast.",
		Phase:         engine.PhaseLoad,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"injection", "redos", "dos"},
		Rules:         []string{rule},
		Escalates: []engine.Escalation{{Level: engine.Dangerous, Adds: "On a page that sets a cookie, where the " +
			"server may be Ruby: X-Forwarded-Host as a long run of letters and \"..\", which Rails before 6.1.7.1 " +
			"and 7.0.4.1 matched with a quadratic pattern to find a cookie's domain (CVE-2023-22792). The header " +
			"is the response's host: a cache keeping the response would serve it to others."}},
	}
}

const (
	// expTarget and polyTarget are how much slower than the control the
	// input may make a response before it stops growing.
	expTarget  = 300 * time.Millisecond
	polyTarget = 500 * time.Millisecond
	// polyCappedTarget is polyTarget when the server refused a longer
	// input: growth that stopped at its cap.
	polyCappedTarget = 150 * time.Millisecond
	// minFloor is the least slowdown counted as one.
	minFloor = 40 * time.Millisecond
	// ceiling is the longest a probe is waited for.
	ceiling = 5 * time.Second
)

// family is a shape of input: prefix, then pump repeated n times, then
// suffix. control is the same length without a long run of anything a
// pattern could repeat over.
type family struct {
	name                 string
	prefix, pump, suffix string
	start, max           int
	control              func(n int) string
}

func (f family) input(n int) string { return f.prefix + strings.Repeat(f.pump, n) + f.suffix }

// alternate is n+1 characters of a and b in turn: runs of one.
func alternate(a, b string) func(n int) string {
	return func(n int) string { return strings.Repeat(a+b, n/2+1)[:n+1] }
}

var families = []family{
	{name: "letters", pump: "a", suffix: "!", start: 12, max: 40, control: alternate("a", "!")},
	{name: "digits", pump: "1", suffix: "!", start: 12, max: 40, control: alternate("1", "!")},
	{name: "backslashes in a quoted string", prefix: `"`, pump: `\`, start: 16, max: 60,
		control: func(n int) string { return "x" + strings.Repeat(`\`, n) }},
}

// sample is one response time for an input of length n.
type sample struct {
	n       int
	d       time.Duration
	timeout bool
}

func (s sample) String() string {
	if s.timeout {
		return fmt.Sprintf("%d: timed out", s.n)
	}
	return fmt.Sprintf("%d: %dms", s.n, s.d.Milliseconds())
}

// sender sends the input of length n, or its control.
type sender func(ctx context.Context, n int, control bool) (*httpx.Exchange, error)

// timed sends and returns how long the response took; a probe that times
// out counts as the ceiling.
func timed(ctx context.Context, send sender, n int, control bool) (sample, *httpx.Exchange, error) {
	cctx, cancel := context.WithTimeout(ctx, ceiling)
	defer cancel()
	start := time.Now()
	ex, err := send(cctx, n, control)
	if err != nil {
		if ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= ceiling) {
			return sample{n: n, d: ceiling, timeout: true}, nil, nil
		}
		return sample{}, nil, err
	}
	return sample{n: n, d: ex.Duration}, ex, nil
}

// baseline is the time the control takes, and the least slowdown that
// counts (above the controls' spread).
type baseline struct {
	base, floor time.Duration
	status      int // the control's status: a probe answered the same wasn't refused
}

// baselineSamples is how many controls the baseline takes: the slowest is
// left out of the spread, so one stall (a pause on a busy server) doesn't
// raise the floor.
const baselineSamples = 5

func measureBaseline(ctx context.Context, send sender, n int) (baseline, error) {
	var ds []time.Duration
	status := 0
	for range baselineSamples {
		s, ex, err := timed(ctx, send, n, true)
		if err != nil || s.timeout {
			return baseline{}, errors.New("control failed")
		}
		if ex != nil {
			status = ex.Response.StatusCode
		}
		ds = append(ds, s.d)
	}
	slices.Sort(ds)
	return baseline{base: ds[len(ds)/2], floor: max(minFloor, 3*(ds[len(ds)-2]-ds[0])), status: status}, nil
}

// target is how much slower than the control a response must be: at least
// want, and twice the floor on a server whose times vary more, so the
// growth clears the noise.
func (b baseline) target(want time.Duration) time.Duration { return max(want, 2*b.floor) }

// result is a confirmed slowdown.
type result struct {
	samples []sample
	control sample // the control at the slowest length
	repeat  sample // the slowest input, again
	ex      *httpx.Exchange
	base    time.Duration
	growth  string
	perStep float64 // growth per character (exponential) or per doubling
}

// rising is the samples' longest tail in which each is slower than the
// floor and than the one before it: the stretch where time grows with
// length.
func rising(ss []sample, b baseline) []sample {
	i := len(ss)
	for i > 0 {
		e := ss[i-1].d - b.base
		if e < b.floor || (i < len(ss) && ss[i].d <= ss[i-1].d) {
			break
		}
		i--
	}
	return ss[i:]
}

// exponential lengthens the family's input until a response is expTarget
// slower than the baseline: four characters at a time while it isn't
// slower at all, then, once it is, as few as make the next response about
// 2.5 times slower (one character, for a pattern that doubles), so the
// growth is seen at several lengths. If a step went straight past the
// target, the lengths it skipped are filled in.
func exponential(ctx context.Context, log *slog.Logger, send sender, f family, b baseline) (*result, error) {
	tgt := b.target(expTarget)
	var ss []sample
	var last *httpx.Exchange
	add := func(n int) (sample, error) {
		s, ex, err := timed(ctx, send, n, false)
		if err != nil {
			return s, err
		}
		i, _ := slices.BinarySearchFunc(ss, n, func(a sample, n int) int { return a.n - n })
		ss = slices.Insert(ss, i, s)
		if ex != nil && (last == nil || n >= ss[len(ss)-1].n) {
			last = ex
		}
		return s, nil
	}
	for n := f.start; n <= f.max; {
		s, err := add(n)
		if err != nil {
			return nil, err
		}
		e := s.d - b.base
		if s.timeout || e >= tgt {
			break
		}
		step := 4
		if e >= b.floor {
			g := 2.0 // until measured, assume time doubles with each character
			if r := rising(ss, b); len(r) >= 2 {
				p := r[len(r)-2]
				g = math.Pow(float64(e)/float64(p.d-b.base), 1/float64(s.n-p.n))
			}
			step = 1
			if g > 1.05 {
				step = min(max(int(math.Log(2.5)/math.Log(g)), 1), 4)
			}
		}
		n += step
	}
	for {
		r := rising(ss, b)
		if len(r) >= 3 || len(r) == 0 || len(r) == len(ss) || r[len(r)-1].d-b.base < tgt {
			break
		}
		below := ss[len(ss)-len(r)-1]
		if r[0].n-1 <= below.n {
			break
		}
		if _, err := add(r[0].n - 1); err != nil {
			return nil, err
		}
	}
	log.Debug("response times", "input", f.name, "baseline", b.base, "floor", b.floor, "samples", fmt.Sprint(ss))
	r := rising(ss, b)
	if len(r) < 3 || r[len(r)-1].d-b.base < tgt {
		return nil, nil
	}
	first, top := r[0], r[len(r)-1]
	g := math.Pow(float64(top.d-b.base)/float64(first.d-b.base), 1/float64(top.n-first.n))
	if g < 1.15 || top.d-b.base < 2*(first.d-b.base) {
		return nil, nil
	}
	return confirm(ctx, send, r, b, last, "exponential", g)
}

// polyStart and polyMax bound the length the header probes double over.
const (
	polyStart = 2000
	polyMax   = 64000
)

// polynomial doubles the input's length from polyStart until a response is
// polyTarget slower than the baseline, then fills in lengths between the
// slow ones (each about 1.4 times the one before) until three are slow.
// Time must grow at least as the length to the power 1.5 across them (2
// for quadratic time; 1 would be linear).
func polynomial(ctx context.Context, log *slog.Logger, send sender, b baseline) (*result, error) {
	start, maxN := polyStart, polyMax
	tgt := b.target(polyTarget)
	var ss []sample
	var last *httpx.Exchange
	capped := false // the server refused a longer input
	// add sends length n, or reports that the server refused it (too long).
	add := func(n int) bool {
		s, ex, err := timed(ctx, send, n, false)
		// 406 is content negotiation's answer (Rails for an Accept it
		// can't serve), and the control's own status (a 401 for a token
		// that isn't valid) the page's: the request was read, not refused
		// for its length.
		if err != nil {
			return false
		}
		if ex == nil {
			// timed out: counted as the ceiling, below
		} else if st := ex.Response.StatusCode; st >= 400 && st != http.StatusNotAcceptable && st != b.status {
			capped = true
			return false
		}
		i, _ := slices.BinarySearchFunc(ss, n, func(a sample, n int) int { return a.n - n })
		ss = slices.Insert(ss, i, s)
		if ex != nil && n >= ss[len(ss)-1].n {
			last = ex
		}
		return true
	}
	for n := start; n <= maxN; n *= 2 {
		if !add(n) {
			break
		}
		if s := ss[len(ss)-1]; s.timeout || s.d-b.base >= tgt {
			break
		}
	}
	// A server that caps the input's length (Puma's query string, about
	// 10 KB; Node's headers, 16 KB) stops the growth short: lengths up to
	// the cap are tried (three quarters, then seven eighths of the way to
	// the refused one), and what shows below it is enough when it clears
	// a lower mark (lengths between are added below).
	if capped && len(ss) > 0 {
		tgt = b.target(polyCappedTarget)
		top := ss[len(ss)-1].n
		for _, m := range []int{top * 3 / 2, top * 7 / 4} {
			if !add(m) {
				break
			}
		}
	}
	for range 3 {
		r := rising(ss, b)
		if len(r) >= 3 || len(r) == 0 || len(r) == len(ss) || r[len(r)-1].d-b.base < tgt {
			break
		}
		lo := ss[len(ss)-len(r)-1].n // the fastest below the floor
		if len(r) >= 2 {
			lo = r[len(r)-2].n
		}
		hi := r[len(r)-1].n
		m := int(math.Sqrt(float64(lo) * float64(hi)))
		if m <= lo || m >= hi {
			break
		}
		if !add(m) {
			break
		}
	}
	log.Debug("response times", "input", "spaces", "baseline", b.base, "floor", b.floor, "samples", fmt.Sprint(ss))
	r := rising(ss, b)
	if len(r) < 3 {
		return nil, nil
	}
	first, top := r[0], r[len(r)-1]
	if top.d-b.base < tgt {
		return nil, nil
	}
	k := math.Log(float64(top.d-b.base)/float64(first.d-b.base)) / math.Log(float64(top.n)/float64(first.n))
	if k < 1.5 {
		return nil, nil
	}
	return confirm(ctx, send, r, b, last, "polynomial", math.Pow(2, k))
}

// confirmRounds is how many times confirm sends the control and the input.
const confirmRounds = 3

// confirm sends the control at the slowest length and the slowest input, in
// turn: a pattern is slow for the input every time, and the control stays
// fast, where a busy server is slow for either now and then (Mealie, whose
// database was locked). When the slowest timed out, the one before it is
// repeated instead.
func confirm(ctx context.Context, send sender, r []sample, b baseline, ex *httpx.Exchange, growth string, g float64) (*result, error) {
	top := r[len(r)-1]
	if top.timeout {
		top = r[len(r)-2]
	}
	slower := top.d - b.base
	var controls, inputs []sample
	for range confirmRounds {
		c, _, err := timed(ctx, send, top.n, true)
		if err != nil {
			return nil, err
		}
		controls = append(controls, c)
		s, aex, err := timed(ctx, send, top.n, false)
		if err != nil || s.d-b.base < max(b.floor, slower/4) {
			return nil, err
		}
		inputs = append(inputs, s)
		if aex != nil {
			ex = aex
		}
	}
	// One stall is let pass.
	median := func(ss []sample) sample {
		slices.SortFunc(ss, func(a, b sample) int { return int(a.d - b.d) })
		return ss[len(ss)/2]
	}
	c, again := median(controls), median(inputs)
	if c.timeout || again.d-b.base < slower/2 || c.d-b.base >= max(minFloor, slower/4) || ex == nil {
		return nil, nil
	}
	return &result{samples: r, control: c, repeat: again, ex: ex, base: b.base, growth: growth, perStep: g}, nil
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	if !env.Allows(engine.Intrusive) {
		return nil // the probes load the server: never below the intrusive level
	}
	// The header probes are for particular frameworks: a form's
	// Content-Type for python-multipart (FastAPI, Starlette), and
	// If-None-Match for Rails and Express. They are skipped where the stack
	// rules out the language.
	profile := stack.Of(env)
	noMultipart, whyMP := profile.Excludes(stack.Language, "python")
	noINM, whyINM := profile.Excludes(stack.Language, "ruby", "node")
	noRack, whyRack := profile.Excludes(stack.Language, "ruby")
	if noMultipart {
		env.Note("skipped the Content-Type probe for python-multipart (CVE-2024-24762), which cannot apply to this stack: " + whyMP + "; --stack off sends it")
	}
	if noRack {
		env.Note("skipped the Content-Type spaces probe for Rack (CVE-2024-25126), which cannot apply to this stack: " + whyRack + "; --stack off sends it")
	}
	if noINM {
		env.Note("skipped the If-None-Match probe for Rails and Express (CVE-2023-22795, CVE-2017-16119), which cannot apply to this stack: " + whyINM + "; --stack off sends it")
	}
	// Go's regular expressions (RE2) and Rust's run in linear time: no
	// input backtracks. The per-point probes are left out where the stack
	// shows either.
	linear := profile.Has(stack.Language, "go", stack.Certain) || profile.Has(stack.Language, "rust", stack.Certain)
	if linear {
		env.Note("skipped the parameter probes: the stack's regular expressions run in linear time (Go's RE2, Rust's), " +
			"so no input can backtrack; --stack off sends them")
	}
	posts, skipped := map[string]bool{}, 0
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		// Only inputs an application likely matches against a pattern (an
		// address, a formatted number, a name, a search): a run of
		// requests per input, each slower than the last, for nothing
		// elsewhere (63,000 on NetBox).
		switch {
		case linear:
		case !inject.LooksValidated(p):
			skipped++
		default:
			if f := testPoint(ctx, env, p); f != nil {
				env.Emit(*f)
			}
		}
		// A form's Content-Type, once per form: a quoted option
		// (python-multipart), then a run of spaces (Rack).
		if (p.Location == inject.LocForm || p.Location == inject.LocMultipart) && !posts[p.Method+" "+p.URL.String()] {
			posts[p.Method+" "+p.URL.String()] = true
			var f *finding.Finding
			if !noMultipart {
				f = testContentType(ctx, env, p)
			}
			if f == nil && !noRack {
				f = testContentTypeSpaces(ctx, env, p)
			}
			if f != nil {
				env.Emit(*f)
			}
		}
	}
	if skipped > 0 {
		env.Log.Debug("inputs not likely matched against a pattern, not probed", "count", skipped)
	}
	if ex := etagPage(env); ex != nil && !noINM {
		if f := testIfNoneMatch(ctx, env, ex.Request.URL.String()); f != nil {
			env.Emit(*f)
		}
	}
	// Cookie on the site's first page, for Python's http.cookies (Bottle,
	// CherryPy) and Tornado's copy of it.
	if !noMultipart {
		if pages := facts.SortedPages(env.KB); len(pages) > 0 {
			if f := testCookie(ctx, env, pages[0].Request.URL.String()); f != nil {
				env.Emit(*f)
			}
		}
	}
	// Accept-Encoding and Accept on the site's first page, for Rack and
	// Rails.
	if !noRack {
		if pages := facts.SortedPages(env.KB); len(pages) > 0 {
			u := pages[0].Request.URL.String()
			if f := testAcceptEncoding(ctx, env, u); f != nil {
				env.Emit(*f)
			}
			if f := testAccept(ctx, env, u); f != nil {
				env.Emit(*f)
			}
			if f := testForwarded(ctx, env, u); f != nil {
				env.Emit(*f)
			}
			if f := testQueryString(ctx, env, u); f != nil {
				env.Emit(*f)
			}
		}
		if u := staticFile(env); u != "" {
			if f := testRange(ctx, env, u); f != nil {
				env.Emit(*f)
			}
		}
		if u := tokenPage(env); u != "" {
			if f := testTokenAuth(ctx, env, u); f != nil {
				env.Emit(*f)
			}
		}
		if u := cookiePage(env); u != "" && env.Allows(engine.Dangerous) {
			if f := testForwardedHost(ctx, env, u); f != nil {
				env.Emit(*f)
			}
		}
	}
	return nil
}

// testForwarded sends a Forwarded header of "for=a", a long run of
// spaces, then "x;": Rack 3.0 reads Forwarded to work out the request's
// host and scheme (for any absolute URL the app builds) and split it with
// /\s*;\s*/ before 3.0.9.1, quadratic over the run on Ruby before 3.2
// (CVE-2024-26146). "for=" names the client, not the host, and the value
// doesn't parse: the host Rack works out stays the same. The control
// writes letters in place of the spaces.
func testForwarded(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		run := strings.Repeat(" ", n)
		if control {
			run = strings.Repeat("y", n)
		}
		req.Header.Set("Forwarded", "for=a"+run+"x;")
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`for=a, %s spaces, "x;"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "Forwarded", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "spaces in a Forwarded header", "Forwarded")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Forwarded"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2024-26146 (Rack 3.0 before 3.0.9.1, on Ruby before 3.2) when the server is Rack"
	return f
}

// tokenAuth is a 401's WWW-Authenticate asking for a token (Rails's
// authenticate_or_request_with_http_token: Token realm="Application").
var tokenAuth = regexp.MustCompile(`(?i)^\s*(?:Token|Bearer)\b`)

// tokenPage is a page of the site's that refused the scan (401) asking for
// a token: one of its pages, or a request it was refused.
func tokenPage(env *engine.Env) string {
	all := append(facts.SortedPages(env.KB), env.HTTP.Refused()...)
	for _, ex := range all {
		if ex.Response.StatusCode == http.StatusUnauthorized && strings.EqualFold(ex.Request.URL.Host, env.Target.Host) &&
			tokenAuth.MatchString(ex.Response.Header.Get("WWW-Authenticate")) {
			return ex.Request.URL.String()
		}
	}
	return ""
}

// testTokenAuth sends a page asking for a token an Authorization header of
// "Token a", a long run of spaces, then "x,": Rails's token authentication
// split it with /\s*[,;\t]\s*/ before 7.1.4.1, 7.0.8.5 and 6.1.7.9,
// quadratic over the run on Ruby before 3.2 (CVE-2024-47887). The control
// writes letters in place of the spaces.
func testTokenAuth(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		run := strings.Repeat(" ", n)
		if control {
			run = strings.Repeat("y", n)
		}
		req.Header.Set("Authorization", "Token a"+run+"x,")
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`Token a, %s spaces, "x,"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "Authorization", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "spaces in a token's parameters", "Authorization")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Authorization"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2024-47887 (Rails before 7.1.4.1, 7.0.8.5, 6.1.7.9, on Ruby before 3.2) when the server is Rails"
	return f
}

// testQueryString sends a page a query string of a long run of letters
// with no "=", then "&=x": Rails logs each request's query string filtered
// (filter_parameters) and matched it with /([^&;=]+)=([^&;=]+)/ before
// 7.1.4.1, 7.0.8.5 and 6.1.7.9, quadratic over such a run on Ruby before
// 3.2 (CVE-2024-41128). The control is the same letters as a value
// ("yw=aaa...&x=x"), which matches at once. Servers cap a query's length
// (Puma at about 10 KB): the growth shows below it, or the probe is
// refused and nothing is reported.
func testQueryString(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	base, err := url.Parse(u)
	if err != nil {
		return nil
	}
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		q := *base
		q.RawQuery = "yw" + strings.Repeat("a", n) + "&=x"
		if control {
			q.RawQuery = "yw=" + strings.Repeat("a", n) + "&x=x"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, q.String(), nil)
		if err != nil {
			return nil, err
		}
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`yw, %s letters, "&=x"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "(query string)", ParameterIn: string(inject.LocQuery)}
	f := build(r, loc, desc, "a query string's letters without an =", "query string")
	f.Evidence.Data["cve"] = "CVE-2024-41128 (Rails before 7.1.4.1, 7.0.8.5, 6.1.7.9, on Ruby before 3.2: its log's parameter " +
		"filtering) when the server is Rails"
	return f
}

// testCookie sends a Cookie whose value is quoted and holds a long run of
// escaped backslashes: Python's http.cookies unquoted such a value with
// work quadratic in the run before 3.12.6, 3.11.10, 3.10.15 and 3.9.20
// (CVE-2024-7592), as Tornado's copy of it did before 6.4.2
// (CVE-2024-52804); frameworks parse the whole header on reading any
// cookie. The control quotes a run of letters as long.
func testCookie(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		run := strings.Repeat(`\\`, n/2)
		if control {
			run = strings.Repeat("ab", n/2)
		}
		req.Header.Set("Cookie", `yw="`+run+`"`)
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`yw="%s backslashes, each escaped"`, thousands(top.n/2))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "Cookie", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "escaped backslashes in a quoted cookie value", "Cookie")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Cookie"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2024-7592 (Python's http.cookies before 3.12.6, 3.11.10, 3.10.15, 3.9.20: Bottle, " +
		"CherryPy) or CVE-2024-52804 (Tornado before 6.4.2) when the server is Python"
	return f
}

// cookiePage is the first page of the site's fetched with GET that set a
// cookie.
func cookiePage(env *engine.Env) string {
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method == http.MethodGet && strings.EqualFold(ex.Request.URL.Host, env.Target.Host) &&
			len(ex.Response.Header.Values("Set-Cookie")) > 0 {
			return ex.Request.URL.String()
		}
	}
	return ""
}

// testForwardedHost sends a page that sets a cookie an X-Forwarded-Host
// of a long run of letters, then "..": Rails before 6.1.7.1 and 7.0.4.1
// found the domain of a cookie set with domain: :all (as a session cookie
// shared with subdomains is) by matching the request's host, which the
// header sets, with /[^.]*\.([^.]*|..\...|...\...)$/, quadratic over such
// a run on Ruby before 3.2 (CVE-2023-22792). The control ends ".b", which
// the pattern matches at once. Only at the dangerous level: the header
// becomes the host the response is built for, and a cache in front could
// keep that response for others.
func testForwardedHost(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		v := strings.Repeat("a", n) + ".."
		if control {
			v = strings.Repeat("a", n) + ".b"
		}
		req.Header.Set("X-Forwarded-Host", v)
		req.Header.Set("Cache-Control", "no-cache")
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`%s letters, ".."`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "X-Forwarded-Host", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "letters before two dots in a host", "X-Forwarded-Host")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["X-Forwarded-Host"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2023-22792 (Rails before 6.1.7.1 and 7.0.4.1, on Ruby before 3.2, a cookie set with " +
		"domain: :all) when the server is Rails"
	return f
}

// testPoint tries each family on the point until one is slow.
func testPoint(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	var b baseline
	for i, f := range families {
		send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
			v := f.input(n)
			if control {
				v = f.control(n)
			}
			req, err := p.Build(ctx, v, inject.Replace)
			if err != nil {
				return nil, err
			}
			return env.HTTP.Do(req)
		}
		if i == 0 {
			var err error
			if b, err = measureBaseline(ctx, send, f.max); err != nil {
				return nil
			}
		}
		r, err := exponential(ctx, env.Log, send, f, b)
		if err != nil {
			return nil
		}
		if r != nil {
			loc := finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)}
			top := r.samples[len(r.samples)-1]
			return build(r, loc, f.input(top.n), f.name, "the parameter")
		}
	}
	return nil
}

// quoted is the Content-Type option's family.
var quoted = families[2]

// testContentType adds an option to the form's Content-Type whose quoted
// value is a run of backslashes, never closed.
func testContentType(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	var ctype string
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := p.Build(ctx, p.Value, inject.Replace)
		if err != nil {
			return nil, err
		}
		ctype = req.Header.Get("Content-Type")
		opt := `; yw=` + quoted.input(n)
		if control {
			opt = `; yw=` + quoted.control(n)
		}
		req.Header.Set("Content-Type", ctype+opt)
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, quoted.max)
	if err != nil {
		return nil
	}
	r, err := exponential(ctx, env.Log, send, quoted, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	loc := finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: "Content-Type", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, ctype+"; yw="+quoted.input(top.n), quoted.name, "an option of the form's Content-Type")
	f.Evidence.Data["cve"] = "CVE-2024-24762 (python-multipart before 0.0.7) when the server is FastAPI or Starlette"
	return f
}

// testContentTypeSpaces adds a long run of spaces, a character, and a
// semicolon to the form's Content-Type, doubling the run from 2,000 to
// 64,000: a media type split with /\s*[;,]\s*/ takes quadratic time over it
// (Rack before 3.0.9.1 and 2.2.8.1, CVE-2024-25126). The control writes
// letters in place of the spaces.
func testContentTypeSpaces(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	var ctype string
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := p.Build(ctx, p.Value, inject.Replace)
		if err != nil {
			return nil, err
		}
		ctype = req.Header.Get("Content-Type")
		pad := strings.Repeat(" ", n)
		if control {
			pad = strings.Repeat("x", n)
		}
		req.Header.Set("Content-Type", ctype+pad+"x;")
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, 2000)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`%s, %s spaces, "x;"`, ctype, thousands(top.n))
	loc := finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: "Content-Type", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "spaces in a media type", "the form's Content-Type")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Content-Type"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2024-25126 (Rack before 3.0.9.1 and 2.2.8.1, on Ruby before 3.2) when the server is Rack (Rails, Sinatra)"
	return f
}

// etagPage is the first page with an ETag (fetched with GET), whose
// If-None-Match the server compares.
func etagPage(env *engine.Env) *httpx.Exchange {
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method == http.MethodGet && ex.Response.StatusCode == http.StatusOK && ex.Response.Header.Get("ETag") != "" {
			return ex
		}
	}
	return nil
}

// inmInput is If-None-Match's input: spaces between two characters (a
// server strips them at either end), then a comma.
func inmInput(n int, control bool) string {
	if control {
		return strings.Repeat("x", n+1) + "x,"
	}
	return "x" + strings.Repeat(" ", n) + "x,"
}

// testIfNoneMatch sends If-None-Match with a long run of spaces, doubling it
// from 2,000 to 64,000.
func testIfNoneMatch(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	f := testListHeader(ctx, env, u, "If-None-Match")
	if f != nil {
		f.Evidence.Data["cve"] = "CVE-2023-22795 (Rails before 7.0.4.1 on Ruby before 3.2) or CVE-2017-16119 (Express before 4.15.5) when the server is one of these"
	}
	return f
}

// testAcceptEncoding sends Accept-Encoding with the same run of spaces:
// Rack's quality-value parsing (Rack::Deflater, Rails) split it with
// /\s*,\s*/ before 2.2.6.4 and 3.0.6.1 (CVE-2023-27539).
func testAcceptEncoding(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	f := testListHeader(ctx, env, u, "Accept-Encoding")
	if f != nil {
		f.Evidence.Data["cve"] = "CVE-2023-27539 (Rack before 2.2.6.4 and 3.0.6.1, on Ruby before 3.2) when the server is Rack (Rails, Sinatra)"
	}
	return f
}

// testAccept sends Accept as a media type, a long run of spaces, a
// character, and a semicolon: Rails 7.1 before 7.1.3.1 looked for its
// quality parameter with /\s*;\s*q="?/, quadratic over the run on Ruby
// before 3.2 (CVE-2024-26142). The control is the media type with a
// parameter of letters, as long.
func testAccept(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		v := "text/html" + strings.Repeat(" ", n) + "x;"
		if control {
			// A media type Rails still takes (letters for spaces would
			// make it unknown: 406), its parameter a run of letters.
			v = "text/html;" + strings.Repeat("x", n+1)
		}
		req.Header.Set("Accept", v)
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`text/html, %s spaces, "x;"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "Accept", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "spaces in a media type", "Accept")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Accept"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2024-26142 (Rails 7.1 before 7.1.3.1, on Ruby before 3.2) when the server is Rails"
	return f
}

// staticExt is a static file's extension: what a server serves itself,
// answering Range requests.
var staticExt = regexp.MustCompile(`(?i)\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|txt)$`)

// staticFile is a static file of the site's: a page fetched, or a file a
// page links to (a stylesheet, a script, an image).
func staticFile(env *engine.Env) string {
	for _, ex := range facts.SortedPages(env.KB) {
		if u := ex.Request.URL; strings.EqualFold(u.Host, env.Target.Host) && staticExt.MatchString(u.Path) {
			return u.String()
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		links, _ := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, l := range links {
			if strings.EqualFold(l.Host, env.Target.Host) && staticExt.MatchString(l.Path) {
				return l.String()
			}
		}
	}
	return ""
}

// testRange asks a static file for a Range of a long run of digits, then
// "x-": Rack's byte range parsing matched each range with /(\d*)-(\d*)/
// before 2.2.6.2 and 3.0.4.1, quadratic over the run on Ruby before 3.2
// (CVE-2022-44570). The control writes letters in place of the digits.
func testRange(ctx context.Context, env *engine.Env, u string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		run := strings.Repeat("1", n)
		if control {
			run = strings.Repeat("a", n)
		}
		req.Header.Set("Range", "bytes="+run+"x-")
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, polyStart)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`bytes=, %s digits, "x-"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: "Range", ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "digits in a byte range", "Range")
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers["Range"] = []string{desc}
	}
	f.Evidence.Data["cve"] = "CVE-2022-44570 (Rack before 2.2.6.2 and 3.0.4.1, on Ruby before 3.2) when the server is Rack (Rails, Sinatra)"
	return f
}

// testListHeader sends header, a comma-separated list, with a long run of
// spaces, doubling it from 2,000 to 64,000.
func testListHeader(ctx context.Context, env *engine.Env, u, header string) *finding.Finding {
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set(header, inmInput(n, control))
		return env.HTTP.Do(req)
	}
	b, err := measureBaseline(ctx, send, 2000)
	if err != nil {
		return nil
	}
	r, err := polynomial(ctx, env.Log, send, b)
	if err != nil || r == nil {
		return nil
	}
	top := r.samples[len(r.samples)-1]
	desc := fmt.Sprintf(`"x", %s spaces, "x,"`, thousands(top.n))
	loc := finding.Location{URL: u, Method: http.MethodGet, Parameter: header, ParameterIn: string(inject.LocHeader)}
	f := build(r, loc, desc, "spaces in a list header", header)
	if f.Evidence.Request != nil {
		f.Evidence.Request.Headers[header] = []string{desc}
	}
	return f
}

func build(r *result, loc finding.Location, payload, input, where string) *finding.Finding {
	ev := r.ex.Evidence()
	ev.Payload = payload
	var times []string
	for _, s := range r.samples {
		t := strconv.FormatInt(s.d.Milliseconds(), 10) + " ms"
		if s.timeout {
			t = "over " + t
		}
		times = append(times, thousands(s.n)+": "+t)
	}
	top := r.samples[len(r.samples)-1]
	if top.timeout {
		top = r.samples[len(r.samples)-2]
	}
	growth := fmt.Sprintf("about %.1f times slower for each character more", r.perStep)
	conf := finding.ConfidenceCertain
	if r.growth == "polynomial" {
		growth = fmt.Sprintf("about %.1f times slower each time the length doubles", r.perStep)
		conf = finding.ConfidenceFirm
	}
	ev.Data = map[string]string{
		"input":     input + " in " + where,
		"growth":    r.growth + ": " + growth,
		"timings":   strings.Join(times, ", "),
		"baseline":  strconv.FormatInt(r.base.Milliseconds(), 10) + " ms",
		"control":   fmt.Sprintf("%d ms for the control of length %s", r.control.d.Milliseconds(), thousands(top.n)),
		"repeated":  fmt.Sprintf("%d ms for length %s again", r.repeat.d.Milliseconds(), thousands(top.n)),
		"technique": "timing",
	}
	return &finding.Finding{RuleID: rule, Confidence: conf, Location: loc, Evidence: ev}
}

// thousands formats n with commas.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
