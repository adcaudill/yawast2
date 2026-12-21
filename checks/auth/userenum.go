// Package auth contains checks of authentication features.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(UserEnum{}) }

const (
	ruleResponse = "auth.user-enum.response"
	ruleTiming   = "auth.user-enum.timing"
)

// defaultUsernames are common account names tried after any configured ones.
var defaultUsernames = []string{"admin", "administrator", "root", "test", "user", "guest", "demo", "support", "info", "webmaster"}

var (
	// WordPress's sign-in form names its username field "log".
	userFieldPattern = regexp.MustCompile(`(?i)user|login|e-?mail|account|uname|^name$|^log$`)
	resetPattern     = formintent.ResetPath
)

// UserEnum looks for login and password-reset forms that reveal whether an
// account exists, through either the response or its timing.
//
// Candidate usernames (configured ones first, then accounts the site
// disclosed, such as WordPress's user list, then common names) are compared
// against random names that cannot exist. Response-based detection requires a
// candidate's page to differ consistently from the controls, which must agree
// with each other. Timing-based detection interleaves candidate and control
// requests and requires every candidate sample to be slower than every
// control sample, by a margin well above the observed jitter.
//
// Submitting login forms with wrong passwords can lock accounts, and
// submitting reset forms sends email, so this check is intrusive, and each
// real username is submitted at most maxAttempts times in the whole scan
// (the random controls, which can't be accounts, as often as needed).
// Reset forms are tried only with the usernames given with --username: a
// guessed address (admin@ the domain) may be a real mailbox.
type UserEnum struct{}

// maxDisclosed bounds the disclosed accounts tried: a few show whether the
// form tells accounts apart, without signing in as every user listed.
const maxDisclosed = 5

// maxAttempts bounds the submissions of one username across the scan's
// forms: below the common lockout limit of five failed sign-ins.
const maxAttempts = 4

// budget counts each username's submissions, by kind of form: failed
// sign-ins count toward a lockout (shared with the scan's other checks
// that guess passwords), reset requests toward the mail sent.
type budget struct {
	guesses *signinBudget
	resets  map[string]int
}

func (b budget) left(kind, u string) int {
	if kind == "login" {
		return b.guesses.left(u)
	}
	return maxAttempts - b.resets[u]
}

func (b budget) take(kind, u string) bool {
	if kind == "login" {
		return b.guesses.take(u)
	}
	if b.resets[u] >= maxAttempts {
		return false
	}
	b.resets[u]++
	return true
}

func (UserEnum) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.user-enum",
		Name: "User enumeration",
		Description: "Submits login and password-reset forms with likely and impossible usernames and " +
			"compares responses and response times.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		// After default credentials: they share the budget of guessed
		// sign-ins, and a product's default account goes first.
		After: []string{"auth.default-credentials"},
		Tags:  []string{"auth"},
		Rules: []string{ruleResponse, ruleTiming},
	}
}

type target struct {
	point inject.Point
	kind  string // login or reset
}

func (UserEnum) Run(ctx context.Context, env *engine.Env) error {
	b := budget{guesses: guessBudget(env), resets: map[string]int{}}
	resetSkipped := false
	test := func(t target) *finding.Finding {
		if t.kind == "reset" && len(env.Settings.Usernames) == 0 {
			resetSkipped = true
			return nil
		}
		return testForm(ctx, env, t, b)
	}
	defer func() {
		if resetSkipped {
			env.Note("password reset forms were not tested: they send email to the accounts named; " +
				"give --username with a test account to test them")
		}
	}()
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if err := ctx.Err(); err != nil {
			return err
		}
		t, ok := classify(f)
		if !ok {
			continue
		}
		t.point = withPageCookies(ctx, env, f.Page, t.point)
		if fd := test(t); fd != nil {
			env.Emit(*fd)
		}
	}
	// Sign-in and reset screens submitted by script, captured in a browser
	// (discovery.render): their requests are replayed here.
	for _, c := range engine.Slice(env.KB, facts.CapturedLogins) {
		if err := ctx.Err(); err != nil {
			return err
		}
		kind := "login"
		if !c.Password {
			if !resetPattern.MatchString(c.Page.Path) && !resetPattern.MatchString(c.Point.URL.Path) {
				continue
			}
			kind = "reset"
		}
		t := target{point: c.Point, kind: kind}
		if kind == "reset" && len(env.Settings.Usernames) == 0 {
			resetSkipped = true
			continue
		}
		if !replays(ctx, env, c) {
			continue
		}
		if fd := test(t); fd != nil {
			env.Emit(*fd)
		}
	}
	return nil
}

// withPageCookies loads the form's page, as a browser does before it
// submits the form, and returns the point carrying the cookies the page
// set. WordPress's sign-in page sets a test cookie and, without it, answers
// every attempt with the same "cookies are blocked" error.
func withPageCookies(ctx context.Context, env *engine.Env, page *url.URL, p inject.Point) inject.Point {
	if page == nil {
		return p
	}
	ex, err := env.HTTP.Get(ctx, page.String())
	if err != nil {
		return p
	}
	var pairs []string
	for _, c := range ex.Response.Cookies() {
		if c.MaxAge >= 0 && c.Value != "" && (c.Expires.IsZero() || c.Expires.After(time.Now())) {
			pairs = append(pairs, c.Name+"="+c.Value)
		}
	}
	if len(pairs) == 0 {
		return p
	}
	p.Header = p.Header.Clone()
	if p.Header == nil {
		p.Header = http.Header{}
	}
	if prev := p.Header.Get("Cookie"); prev != "" {
		pairs = append([]string{prev}, pairs...)
	}
	p.Header.Set("Cookie", strings.Join(pairs, "; "))
	return p
}

// replays reports whether the captured request, sent again by the HTTP
// client, gets the response status the browser got: a per-request token or
// signature added by the page's script makes replays fail, and their
// responses would mean nothing.
func replays(ctx context.Context, env *engine.Env, c facts.CapturedLogin) bool {
	ex, err := send(ctx, env, c.Point, c.Point.Value)
	if err != nil {
		return false
	}
	if c.Status != 0 && ex.Response.StatusCode != c.Status {
		env.Note(fmt.Sprintf("the sign-in captured on %s could not be replayed (status %d, the browser got %d; the page's "+
			"script probably adds a per-request token): user enumeration skipped it", c.Page, ex.Response.StatusCode, c.Status))
		return false
	}
	return true
}

// classify identifies login forms (a username and a password field) and
// reset forms (a single username field on a reset/forgot page). Decoy
// fields don't count.
func classify(f facts.Form) (target, bool) {
	var userField string
	passwords, visible := 0, 0
	for _, fld := range f.Form.Fields {
		if decoyField.MatchString(fld.Name) {
			continue // Gitea's _autofill_dummy_username and _password (passwordchange.go)
		}
		switch fld.Type {
		case "password":
			passwords++
		case "text", "email":
			visible++
			if userField == "" && userFieldPattern.MatchString(fld.Name) {
				userField = fld.Name
			}
		}
	}
	if userField == "" {
		return target{}, false
	}
	kind := ""
	switch {
	case passwords == 1 && !inject.PageFormHazard(f.Page, f.Form).Found():
		// Not a form the safety filter holds (a resource's settings with a
		// mirror's password).
		kind = "login"
	case passwords == 0 && visible == 1 && (resetPattern.MatchString(f.Form.Action.Path) || resetPattern.MatchString(f.Page.Path)):
		kind = "reset"
	default:
		return target{}, false
	}
	for _, p := range inject.FromForm(f.Form, "user-enum") {
		if p.Name != userField {
			continue
		}
		if p.Body != nil {
			body := url.Values{}
			for k, v := range p.Body {
				body[k] = slices.Clone(v)
			}
			for _, fld := range f.Form.Fields {
				if fld.Type == "password" {
					body.Set(fld.Name, "Yw!"+inject.Token(12))
				}
			}
			p.Body = body
		}
		return target{point: p, kind: kind}, true
	}
	return target{}, false
}

func candidates(env *engine.Env, kind string) []string {
	out := slices.Clone(env.Settings.Usernames)
	if kind == "reset" {
		return out // see UserEnum
	}
	// Accounts the site disclosed (WordPress's user list), then common names.
	disclosed := engine.Slice(env.KB, facts.Usernames)
	out = append(out, disclosed[:min(len(disclosed), maxDisclosed)]...)
	out = append(out, defaultUsernames...)
	if host := env.Target.Hostname(); net.ParseIP(host) == nil && strings.Contains(host, ".") {
		domain := strings.TrimPrefix(host, "www.")
		out = append(out, "admin@"+domain, "info@"+domain)
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(s string) bool {
		if seen[s] {
			return true
		}
		seen[s] = true
		return false
	})
}

// control returns a username that cannot exist, shaped like candidate.
func control(candidate string) string {
	if i := strings.IndexByte(candidate, '@'); i >= 0 {
		return inject.Token(12) + candidate[i:]
	}
	return inject.Token(12)
}

func send(ctx context.Context, env *engine.Env, p inject.Point, username string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, username, inject.Replace)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

func testForm(ctx context.Context, env *engine.Env, t target, b budget) *finding.Finding {
	cands := candidates(env, t.kind)
	f, probes := responseBased(ctx, env, t, cands, b)
	if f != nil {
		return f
	}
	return timingBased(ctx, env, t, cands, b, probes)
}

// sendCand submits a real username, within its budget.
func sendCand(ctx context.Context, env *engine.Env, t target, username string, b budget) (*httpx.Exchange, error) {
	if !b.take(t.kind, username) {
		return nil, errBudget
	}
	return send(ctx, env, t.point, username)
}

var errBudget = errors.New("the username's attempts are spent")

func newFinding(t target, rule, username string, ex *httpx.Exchange, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = username
	data["form"] = t.kind
	data["username"] = username
	ev.Data = data
	return &finding.Finding{
		RuleID:     rule,
		Confidence: finding.ConfidenceFirm,
		Location: finding.Location{
			URL:         t.point.URL.String(),
			Method:      t.point.Method,
			Parameter:   t.point.Name,
			ParameterIn: string(t.point.Location),
		},
		Evidence: ev,
	}
}

// responseBased compares each candidate's response with impossible
// accounts'. It also returns each candidate's first response that matched
// them, a timed sample timingBased needn't send again.
func responseBased(ctx context.Context, env *engine.Env, t target, cands []string, b budget) (*finding.Finding, map[string]*httpx.Exchange) {
	probes := map[string]*httpx.Exchange{}
	type baseline struct {
		cmp  *inject.Comparer
		ex   *httpx.Exchange
		name string
	}
	baselines := map[bool]*baseline{} // keyed by "is email shaped"
	getBaseline := func(cand string) *baseline {
		email := strings.Contains(cand, "@")
		if b, ok := baselines[email]; ok {
			return b
		}
		a, b := control(cand), control(cand)
		ea, err1 := send(ctx, env, t.point, a)
		eb, err2 := send(ctx, env, t.point, b)
		if err1 != nil || err2 != nil {
			baselines[email] = nil
			return nil
		}
		bl := &baseline{cmp: inject.NewComparer(ea, eb, a, b), ex: ea, name: a}
		baselines[email] = bl
		return bl
	}

	for _, cand := range cands {
		if ctx.Err() != nil {
			return nil, probes
		}
		bl := getBaseline(cand)
		if bl == nil {
			continue
		}
		if b.left(t.kind, cand) < 2 {
			continue // no room to confirm
		}
		r1, err := sendCand(ctx, env, t, cand, b)
		if err != nil {
			continue
		}
		if bl.cmp.Same(r1, bl.ex, cand, bl.name) {
			probes[cand] = r1
			continue
		}
		// Confirm: the candidate repeats, a fresh control matches the
		// earlier controls, and the two still differ.
		r2, err1 := sendCand(ctx, env, t, cand, b)
		fresh := control(cand)
		c3, err2 := send(ctx, env, t.point, fresh)
		if err1 != nil || err2 != nil {
			continue
		}
		if bl.cmp.Same(r1, r2, cand) && bl.cmp.Same(c3, bl.ex, fresh, bl.name) && !bl.cmp.Same(r2, c3, cand, fresh) {
			return newFinding(t, ruleResponse, cand, r2, map[string]string{
				"technique":      "response",
				"control":        fresh,
				"status":         strconv.Itoa(r2.Response.StatusCode),
				"control_status": strconv.Itoa(c3.Response.StatusCode),
			}), probes
		}
	}
	return nil, probes
}

const minTimingGap = 25 * time.Millisecond

// minTimingSamples and controlSamples: a candidate needs at least
// minTimingSamples (within its budget), and is compared with
// controlSamples controls, which can be sent freely: every candidate
// sample must be slower than every control sample, which happens by
// chance with odds of 1 in C(n+k, k) (1 in 120 for 3 and 7).
const (
	minTimingSamples = 3
	controlSamples   = 7
)

func timingBased(ctx context.Context, env *engine.Env, t target, cands []string, b budget, probes map[string]*httpx.Exchange) *finding.Finding {
	for _, cand := range cands {
		if ctx.Err() != nil {
			return nil
		}
		// The response check's probe is the first sample, if it sent one:
		// one guessed sign-in fewer for the account.
		probe := probes[cand]
		have := 0
		if probe != nil {
			have = 1
		}
		if b.left(t.kind, cand)+have < minTimingSamples {
			continue
		}
		ctl := control(cand)
		var cs, ks []time.Duration
		var last *httpx.Exchange
		pair := func() bool {
			a := probe
			if a != nil {
				probe = nil
			} else {
				var err error
				if a, err = sendCand(ctx, env, t, cand, b); err != nil {
					return false
				}
			}
			k, err := send(ctx, env, t.point, ctl)
			if err != nil {
				return false
			}
			cs, ks, last = append(cs, a.Duration), append(ks, k.Duration), a
			return true
		}
		ok := true
		for i := 0; ok && i < 2; i++ { // a quick look first
			ok = pair()
		}
		if !ok || slices.Min(cs) <= slices.Max(ks)+minTimingGap/2 {
			continue // quick reject
		}
		for ok && b.left(t.kind, cand) > 0 {
			ok = pair()
		}
		for ok && len(ks) < controlSamples {
			k, err := send(ctx, env, t.point, ctl)
			if ok = err == nil; ok {
				ks = append(ks, k.Duration)
			}
		}
		if !ok || len(cs) < minTimingSamples {
			continue
		}
		spread := slices.Max(ks) - slices.Min(ks)
		gap := median(cs) - median(ks)
		if slices.Min(cs) > slices.Max(ks) && gap >= max(minTimingGap, 2*spread) {
			return newFinding(t, ruleTiming, cand, last, map[string]string{
				"technique":       "timing",
				"control":         ctl,
				"median":          median(cs).Round(time.Millisecond).String(),
				"control_median":  median(ks).Round(time.Millisecond).String(),
				"samples":         strconv.Itoa(len(cs)),
				"control_samples": strconv.Itoa(len(ks)),
			})
		}
	}
	return nil
}

func median(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}
