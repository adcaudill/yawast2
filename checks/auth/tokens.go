package auth

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/tokens"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SessionTokens{}) }

const (
	ruleTokenPredictable = "auth.session.predictable"    //nolint:gosec // a rule ID, not a credential
	ruleTokenShort       = "auth.session.short"          //nolint:gosec // a rule ID, not a credential
	ruleTokenUnder128    = "auth.session.under-128-bits" //nolint:gosec // a rule ID, not a credential
	ruleCSRFWeakToken    = "http.csrf.weak-token"        //nolint:gosec // a rule ID, not a credential
)

// Budgets and pacing.
var (
	tokenSamples = 20
	// tokenGap spaces samples, so a value made from the time (in seconds)
	// changes over a series.
	tokenGap        = 300 * time.Millisecond
	maxTokenSources = 6
	maxTokenPages   = 4
)

// tokenName is a cookie name that says it holds a session or a token.
var tokenName = regexp.MustCompile(`(?i)sess|sid|token|auth|csrf|xsrf|key|ident|(?:^|[-_])u?id$|[a-z]Id$`)

// SessionTokens collects a series of the session and token cookies the site
// issues and looks for how they're made: a counter, the time, a hash of
// either, or too few bits to be unguessable.
//
// Values come from the site's own pages, fetched without any of the scan's
// cookies, as a new visitor (one value each time), and, at --level
// intrusive, from forms with nothing to fill in that set a cookie when
// sent (a "new session" or "generate" button, as DVWA's weak session IDs
// page has), sent with the scan's session. A cookie counts if its name says
// it's a session or a token, or its value is long, and its value changes
// from one to the next. Twenty values are taken, 300 ms apart.
type SessionTokens struct{}

func (SessionTokens) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.session-tokens",
		Name: "Predictable session tokens",
		Description: "Collects twenty of each session or token cookie the site issues (to a new visitor, and, at " +
			"--level intrusive, from forms with nothing to fill in) and reports values that are a counter, the time, " +
			"a hash of either, or too short to be unguessable; and the same of forms' hidden anti-forgery tokens.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Submits forms that have nothing to fill in, to see whether they issue a new session token."}},
		Tags:          []string{"auth", "session"},
		Rules:         []string{ruleTokenPredictable, ruleTokenShort, ruleTokenUnder128, ruleCSRFWeakToken},
	}
}

// tokenSource issues a cookie: send returns the response to one request
// that may set it.
type tokenSource struct {
	name string // the cookie
	how  string // for the report
	send func(ctx context.Context) *httpx.Exchange
	// field, for a form's hidden token (a CSRF token): the input's name,
	// read from the page instead of a cookie.
	field bool
}

// value reads the source's token from a response.
func (src tokenSource) value(ex *httpx.Exchange) string {
	if src.field {
		return hiddenToken(ex, src.name)
	}
	for _, c := range ex.Response.Cookies() {
		if c.Name == src.name && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// csrfField is a hidden input's name that says it holds an anti-forgery
// token.
var csrfField = regexp.MustCompile(`(?i)csrf|xsrf|authenticity|anti.?forgery|requestverification|_token$|^token$|nonce`)

// hiddenToken is the value of the page's hidden input name.
func hiddenToken(ex *httpx.Exchange, name string) string {
	_, forms := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type == "hidden" && fl.Name == name && fl.Value != "" {
				return fl.Value
			}
		}
	}
	return ""
}

// changingFields fetches a page twice, a second apart, and returns its
// hidden anti-forgery inputs whose value differs.
func changingFields(ctx context.Context, send func(context.Context) *httpx.Exchange) []string {
	a := send(ctx)
	if a == nil {
		return nil
	}
	var names []string
	_, forms := htmlx.ParseLinks(a.Request.URL, a.Body)
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type == "hidden" && csrfField.MatchString(fl.Name) && fl.Value != "" && !slices.Contains(names, fl.Name) {
				names = append(names, fl.Name)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	if idle.Sleep(ctx, 1100*time.Millisecond, "the site's clock") != nil {
		return nil
	}
	b := send(ctx)
	if b == nil {
		return nil
	}
	var out []string
	for _, n := range names {
		if v1, v2 := hiddenToken(a, n), hiddenToken(b, n); v1 != "" && v2 != "" && v1 != v2 {
			out = append(out, n)
		}
	}
	return out
}

func (SessionTokens) Run(ctx context.Context, env *engine.Env) error {
	scanCookies := map[string]bool{}
	if s, ok := engine.Get(env.KB, facts.Session); ok {
		for name := range cookieMap(s.Cookie) {
			scanCookies[name] = true
		}
	}
	var sources []tokenSource
	seen := map[string]bool{}
	add := func(name, how string, send func(context.Context) *httpx.Exchange) {
		if len(sources) < maxTokenSources && !seen[name] && !scanCookies[name] {
			seen[name] = true
			sources = append(sources, tokenSource{name: name, how: how, send: send})
		}
	}

	// A new visitor: the pages that set cookies.
	for _, u := range tokenPages(env) {
		get := func(ctx context.Context) *httpx.Exchange {
			req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u, nil)
			if err != nil {
				return nil
			}
			ex, err := env.HTTP.Do(req)
			if err != nil {
				return nil
			}
			return ex
		}
		for _, name := range changing(ctx, get) {
			add(name, "requested "+u+" as a new visitor", get)
		}
		for _, name := range changingFields(ctx, get) {
			if len(sources) < maxTokenSources && !seen["field:"+name] {
				seen["field:"+name] = true
				sources = append(sources, tokenSource{name: name, how: "requested " + u + " as a new visitor, and read its form's " + name, send: get, field: true})
			}
		}
	}

	// Forms with nothing to fill in.
	if env.Allows(engine.Intrusive) {
		for _, f := range engine.Slice(env.KB, facts.Forms) {
			if ctx.Err() != nil || f.Form.Action == nil || !strings.EqualFold(f.Form.Action.Host, env.Target.Host) {
				continue
			}
			if !nothingToFill(f.Form.Fields) || inject.FormHazard(f.Form).Found() {
				continue
			}
			form := f
			send := func(ctx context.Context) *httpx.Exchange {
				values := inject.Fill(form.Form.Fields)
				var req *http.Request
				var err error
				if strings.EqualFold(form.Form.Method, http.MethodPost) {
					req, err = http.NewRequestWithContext(ctx, http.MethodPost, form.Form.Action.String(), strings.NewReader(values.Encode()))
					if err == nil {
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					}
				} else {
					u := *form.Form.Action
					u.RawQuery = values.Encode()
					req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
				}
				if err != nil {
					return nil
				}
				ex, err := env.HTTP.Do(req)
				if err != nil {
					return nil
				}
				return ex
			}
			for _, name := range changing(ctx, send) {
				add(name, "sent the form on "+form.Page.String()+" ("+strings.ToUpper(form.Form.Method)+" "+
					form.Form.Action.Path+")", send)
			}
		}
	}

	for _, src := range sources {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f := sampleSource(ctx, src); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// tokenPages are the pages a new visitor may get cookies from: the
// target, the sign-in page, and crawled pages that set cookies.
func tokenPages(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		if !seen[u] && len(out) < maxTokenPages {
			seen[u] = true
			out = append(out, u)
		}
	}
	add(env.Target.String())
	if s, ok := engine.Get(env.KB, facts.Session); ok && s.LoginURL != nil {
		add(s.LoginURL.String())
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method == http.MethodGet && len(ex.Response.Header.Values("Set-Cookie")) > 0 &&
			strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
			add(ex.Request.URL.String())
		}
	}
	return out
}

// nothingToFill reports a form with no input a person would type into or
// choose: only buttons and hidden fields.
func nothingToFill(fields []htmlx.Field) bool {
	for _, f := range fields {
		switch f.Type {
		case "submit", "button", "reset", "image", "hidden":
		default:
			return false
		}
	}
	return true
}

// changing sends a request twice, a second apart, and returns the names
// of the token cookies it set to a different value each time.
func changing(ctx context.Context, send func(context.Context) *httpx.Exchange) []string {
	a := send(ctx)
	if a == nil || len(a.Response.Cookies()) == 0 {
		return nil
	}
	if idle.Sleep(ctx, 1100*time.Millisecond, "the site's clock") != nil {
		return nil
	}
	b := send(ctx)
	if b == nil {
		return nil
	}
	second := map[string]string{}
	for _, c := range b.Response.Cookies() {
		second[c.Name] = c.Value
	}
	var out []string
	for _, c := range a.Response.Cookies() {
		v2, ok := second[c.Name]
		if !ok || c.Value == "" || v2 == c.Value || c.MaxAge < 0 {
			continue
		}
		// By its name, or a long value that isn't a number (a time or a
		// count, under a name that doesn't say token, isn't one).
		if tokenName.MatchString(c.Name) || (len(c.Value) >= 16 && strings.Trim(c.Value, "0123456789") != "") {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

// sampleSource collects tokenSamples values of src's cookie and reports a
// pattern in them.
func sampleSource(ctx context.Context, src tokenSource) *finding.Finding {
	var values []string
	var at []time.Time
	var first *httpx.Exchange
	for i := 0; i < tokenSamples && ctx.Err() == nil; i++ {
		if i > 0 {
			_ = idle.Sleep(ctx, tokenGap, "the site's clock")
		}
		ex := src.send(ctx)
		if ex == nil {
			continue
		}
		if v := src.value(ex); v != "" {
			values = append(values, v)
			at = append(at, time.Now())
			if first == nil {
				first = ex
			}
		}
	}
	if len(values) < tokenSamples/2 {
		return nil
	}
	p := tokens.Analyze(values, at)
	if p.Kind == "" {
		return nil
	}
	rule := ruleTokenPredictable
	conf := finding.ConfidenceCertain
	switch p.Kind {
	case "short":
		rule, conf = ruleTokenShort, finding.ConfidenceFirm
	case "under-128":
		rule, conf = ruleTokenUnder128, finding.ConfidenceFirm
	}
	where, in := "cookie", string(inject.LocCookie)
	if src.field {
		// An anti-forgery token: predictable or short (under 64 bits) is
		// what matters; ASVS's 128 bits is asked of session tokens.
		if p.Kind == "under-128" {
			return nil
		}
		rule, where, in = ruleCSRFWeakToken, "field", string(inject.LocForm)
	}
	ev := first.Evidence()
	ev.Highlight = src.name + "=" + values[0]
	shown := values[:min(8, len(values))]
	ev.Data = map[string]string{where: src.name, "pattern": p.Kind, "shown": p.Detail, "how": src.how,
		"samples": strings.Join(shown, ", "), "collected": strconv.Itoa(len(values))}
	if len(p.Preimages) > 0 {
		var pre []string
		for _, v := range shown {
			if in, ok := p.Preimages[v]; ok {
				pre = append(pre, v[:8]+"… = hash("+in+")")
			}
		}
		ev.Data["hashed"] = strings.Join(pre, ", ")
	}
	if p.Kind == "short" || p.Kind == "under-128" {
		ev.Data["bits"] = strconv.Itoa(int(p.Bits))
	}
	return &finding.Finding{RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: first.Request.URL.String(), Method: first.Request.Method, Parameter: src.name,
			ParameterIn: in},
		Key: src.name, Evidence: ev}
}
