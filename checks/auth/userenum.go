// Package auth contains checks of authentication features.
package auth

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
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
	userFieldPattern = regexp.MustCompile(`(?i)user|login|e-?mail|account|uname|^name$`)
	resetPattern     = regexp.MustCompile(`(?i)reset|forgot|recover|lost|password`)
)

// UserEnum looks for login and password-reset forms that reveal whether an
// account exists, through either the response or its timing.
//
// Candidate usernames (configured ones first, then common names) are compared
// against random names that cannot exist. Response-based detection requires a
// candidate's page to differ consistently from the controls, which must agree
// with each other. Timing-based detection interleaves candidate and control
// requests and requires every candidate sample to be slower than every
// control sample, by a margin well above the observed jitter.
//
// Submitting login forms with wrong passwords can lock accounts, so this
// check is intrusive.
type UserEnum struct{}

func (UserEnum) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.user-enum",
		Name: "User enumeration",
		Description: "Submits login and password-reset forms with likely and impossible usernames and " +
			"compares responses and response times.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth"},
		Rules:         []string{ruleResponse, ruleTiming},
	}
}

type target struct {
	point inject.Point
	kind  string // login or reset
}

func (UserEnum) Run(ctx context.Context, env *engine.Env) error {
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if err := ctx.Err(); err != nil {
			return err
		}
		t, ok := classify(f)
		if !ok {
			continue
		}
		if fd := testForm(ctx, env, t); fd != nil {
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
		if !replays(ctx, env, c) {
			continue
		}
		if fd := testForm(ctx, env, t); fd != nil {
			env.Emit(*fd)
		}
	}
	return nil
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
// reset forms (a single username field on a reset/forgot page).
func classify(f facts.Form) (target, bool) {
	var userField string
	passwords, visible := 0, 0
	for _, fld := range f.Form.Fields {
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
	case passwords == 1:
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

func candidates(env *engine.Env) []string {
	out := slices.Clone(env.Settings.Usernames)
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

func testForm(ctx context.Context, env *engine.Env, t target) *finding.Finding {
	cands := candidates(env)
	if f := responseBased(ctx, env, t, cands); f != nil {
		return f
	}
	return timingBased(ctx, env, t, cands)
}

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

func responseBased(ctx context.Context, env *engine.Env, t target, cands []string) *finding.Finding {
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
			return nil
		}
		bl := getBaseline(cand)
		if bl == nil {
			continue
		}
		r1, err := send(ctx, env, t.point, cand)
		if err != nil || bl.cmp.Same(r1, bl.ex, cand, bl.name) {
			continue
		}
		// Confirm: the candidate repeats, a fresh control matches the
		// earlier controls, and the two still differ.
		r2, err1 := send(ctx, env, t.point, cand)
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
			})
		}
	}
	return nil
}

const minTimingGap = 25 * time.Millisecond

func timingBased(ctx context.Context, env *engine.Env, t target, cands []string) *finding.Finding {
	sample := func(cand, ctl string, n int, cs, ks []time.Duration) ([]time.Duration, []time.Duration, *httpx.Exchange, bool) {
		var last *httpx.Exchange
		for i := 0; i < n; i++ {
			a, err1 := send(ctx, env, t.point, cand)
			b, err2 := send(ctx, env, t.point, ctl)
			if err1 != nil || err2 != nil {
				return cs, ks, nil, false
			}
			cs, ks, last = append(cs, a.Duration), append(ks, b.Duration), a
		}
		return cs, ks, last, true
	}

	for _, cand := range cands {
		if ctx.Err() != nil {
			return nil
		}
		ctl := control(cand)
		cs, ks, _, ok := sample(cand, ctl, 2, nil, nil)
		if !ok || slices.Min(cs) <= slices.Max(ks)+minTimingGap/2 {
			continue // quick reject
		}
		cs, ks, ex, ok := sample(cand, ctl, 5, cs, ks)
		if !ok {
			continue
		}
		spread := slices.Max(ks) - slices.Min(ks)
		gap := median(cs) - median(ks)
		if slices.Min(cs) > slices.Max(ks) && gap >= max(minTimingGap, 2*spread) {
			return newFinding(t, ruleTiming, cand, ex, map[string]string{
				"technique":      "timing",
				"control":        ctl,
				"median":         median(cs).Round(time.Millisecond).String(),
				"control_median": median(ks).Round(time.Millisecond).String(),
				"samples":        strconv.Itoa(len(cs)),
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
