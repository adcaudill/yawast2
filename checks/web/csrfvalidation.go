package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CSRFValidation{}) }

const ruleCSRFNotValidated = "http.csrf.token-not-validated"

// maxCSRFForms bounds the forms submitted.
const maxCSRFForms = 10

var (
	// destructive recognizes forms not to submit: deleting, signing out,
	// paying, closing an account.
	destructive = regexp.MustCompile(`(?i)delete|remove|destroy|log-?out|sign-?out|unsubscribe|deactivate|close.?account|cancel|purchase|pay(?:ment)?\b|checkout|transfer`)
	// csrfRejection recognizes responses that reject a request for its token
	// (or a missing session): the real token must not get one.
	csrfRejection = regexp.MustCompile(`(?i)csrf|xsrf|authenticity token|request verification|invalid token|token (?:mismatch|expired|invalid|missing)|page (?:has )?expired|session (?:has )?expired`)
)

// CSRFValidation submits POST forms that carry an anti-CSRF token with the
// token as given, then altered and then removed, and reports forms whose
// server answers the same either way: the token protects nothing. Each
// submission fetches the form's page first, for a fresh token and the
// cookies it may be bound to, and sends the Origin and Referer a browser
// would. Two submissions with the real token must answer alike, and not
// with a rejection, so a server that refuses all of them (a check yawast
// can't satisfy) isn't reported. A server that checks the token rejects a
// bad one before it validates the other fields, so made-up field values
// don't hide the difference. It submits each form four times, so it is
// intrusive, and it leaves out sign-in forms, search boxes, and forms whose
// action or fields suggest deleting, signing out, or paying.
type CSRFValidation struct{}

func (CSRFValidation) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.csrf.validation",
		Name: "CSRF token validation",
		Description: "Submits POST forms that carry an anti-CSRF token with the real token, an altered one, and none, " +
			"and reports forms the server accepts either way.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"csrf", "forms"},
		Rules:         []string{ruleCSRFNotValidated},
	}
}

// csrfForm is a form to test, with its token field's name.
type csrfForm struct {
	page   *url.URL
	action *url.URL
	token  string
}

func (CSRFValidation) Run(ctx context.Context, env *engine.Env) error {
	var forms []csrfForm
	seen := map[string]bool{}
	skipped := 0
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		form := f.Form
		if f.Rendered || form.Method != http.MethodPost || form.Action == nil ||
			!strings.EqualFold(form.Action.Host, env.Target.Host) || !changesState(form.Fields) {
			continue
		}
		token := tokenField(form.Fields)
		key := form.Action.Scheme + "://" + form.Action.Host + form.Action.Path
		if token == "" || seen[key] {
			continue
		}
		seen[key] = true
		if looksDestructive(form) {
			skipped++
			continue
		}
		if len(forms) < maxCSRFForms {
			forms = append(forms, csrfForm{page: f.Page, action: form.Action, token: token})
		}
	}
	if skipped > 0 {
		env.Note("forms whose action or fields suggest deleting, signing out, or paying were not submitted")
	}
	for _, f := range forms {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := testCSRFForm(ctx, env, f); fd != nil {
			env.Emit(*fd)
		}
	}
	return nil
}

// tokenField returns the name of a form's anti-CSRF token field: a hidden
// field named like one, with a value.
func tokenField(fields []htmlx.Field) string {
	for _, f := range fields {
		if f.Type == "hidden" && f.Value != "" && csrfField.MatchString(f.Name) {
			return f.Name
		}
	}
	return ""
}

func looksDestructive(form htmlx.Form) bool {
	if destructive.MatchString(form.Action.Path) {
		return true
	}
	for _, f := range form.Fields {
		if (f.Type == "submit" || f.Type == "button") && destructive.MatchString(f.Value) {
			return true
		}
		if destructive.MatchString(f.Name) && f.Type != "hidden" {
			return true
		}
	}
	return false
}

// fresh fetches the form's page, returning its fields as now served, and
// the cookies the page set.
func fresh(ctx context.Context, env *engine.Env, f csrfForm) ([]htmlx.Field, string, bool) {
	ex, err := env.HTTP.Get(ctx, f.page.String())
	if err != nil || ex.Response.StatusCode >= 400 {
		return nil, "", false
	}
	var cookies []string
	for _, c := range ex.Response.Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, form := range forms {
		if form.Method == http.MethodPost && form.Action != nil && form.Action.Path == f.action.Path {
			return form.Fields, strings.Join(cookies, "; "), true
		}
	}
	return nil, "", false
}

// fill gives a form's fields values, as a person would: their own, or a
// plausible one for empty visible fields.
func fill(fields []htmlx.Field) url.Values {
	v := url.Values{}
	for _, f := range fields {
		if f.Name == "" || v.Has(f.Name) {
			continue
		}
		switch f.Type {
		case "submit", "button", "reset", "image", "file":
			continue
		}
		value := f.Value
		if value == "" && f.Type != "hidden" {
			switch f.Type {
			case "email":
				value = "yawast@example.com"
			case "number", "range":
				value = "1"
			case "url":
				value = "https://example.com/"
			case "tel":
				value = "5555550100"
			default:
				value = "yawast"
			}
		}
		v.Set(f.Name, value)
	}
	return v
}

// submit fetches the form fresh and submits it, with the token as served
// (token "" and !remove), replaced by token, or removed.
func submit(ctx context.Context, env *engine.Env, f csrfForm, replace func(string) string, remove bool) (*httpx.Exchange, string, bool) {
	fields, cookies, ok := fresh(ctx, env, f)
	if !ok {
		return nil, "", false
	}
	values := fill(fields)
	real := values.Get(f.token)
	if real == "" {
		return nil, "", false
	}
	sent := real
	switch {
	case remove:
		values.Del(f.token)
		sent = ""
	case replace != nil:
		sent = replace(real)
		values.Set(f.token, sent)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.action.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return nil, "", false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", f.page.Scheme+"://"+f.page.Host)
	req.Header.Set("Referer", f.page.String())
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, "", false
	}
	return ex, sent, true
}

// alter replaces a token with random characters of the same length and
// kind.
func alter(token string) string {
	r := []byte(strings.ToLower(inject.Letters(len(token))))
	for i := range token {
		if token[i] >= '0' && token[i] <= '9' {
			r[i] = '0' + r[i]%10
		}
	}
	if string(r) == token {
		r[0] ^= 1
	}
	return string(r)
}

// takesPost reports whether the action handled the submission: not a 404,
// 405, or 501 (nothing takes the POST there), nor a server error. Identical
// answers from such an endpoint say nothing about the token. Validation
// errors (400, 422) do count: a server that checks the token rejects a bad
// one before it validates the fields.
func takesPost(ex *httpx.Exchange) bool {
	switch s := ex.Response.StatusCode; {
	case s == http.StatusNotFound, s == http.StatusMethodNotAllowed, s == http.StatusNotImplemented, s >= 500:
		return false
	}
	return true
}

func rejected(ex *httpx.Exchange) bool {
	switch ex.Response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, 419:
		return true
	}
	return csrfRejection.Match(ex.Body)
}

// testCSRFForm submits a form with the real token twice, then an altered
// one and none, and reports a form that accepts either.
func testCSRFForm(ctx context.Context, env *engine.Env, f csrfForm) *finding.Finding {
	v1, t1, ok1 := submit(ctx, env, f, nil, false)
	v2, t2, ok2 := submit(ctx, env, f, nil, false)
	if !ok1 || !ok2 || rejected(v1) || rejected(v2) || !takesPost(v1) {
		return nil
	}
	cmp := inject.NewComparer(v1, v2, t1, t2)
	if !cmp.Same(v1, v2, t1, t2) {
		return nil // the response varies: nothing to compare against
	}
	altered, at, ok3 := submit(ctx, env, f, alter, false)
	removed, _, ok4 := submit(ctx, env, f, nil, true)
	var accepted []string
	var shown *httpx.Exchange
	if ok3 && !rejected(altered) && cmp.Same(altered, v1, t1, at) {
		accepted, shown = append(accepted, "altered"), altered
	}
	if ok4 && !rejected(removed) && cmp.Same(removed, v1, t1) {
		accepted = append(accepted, "removed")
		if shown == nil {
			shown = removed
		}
	}
	if shown == nil {
		return nil
	}
	ev := shown.Evidence()
	ev.Label = "Token " + accepted[0]
	ev.Data = map[string]string{
		"token_field": f.token, "page": f.page.String(), "accepted": strings.Join(accepted, ", "),
		"how": "a submission with the token " + strings.Join(accepted, " or ") + " got the same response as one " +
			"with the real token, which the server didn't reject",
	}
	ev.Related = []finding.Exchange{v1.Exchange("Real token")}
	if shown == altered && ok4 {
		ev.Related = append(ev.Related, removed.Exchange("Token removed"))
	}
	return &finding.Finding{RuleID: ruleCSRFNotValidated, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: f.action.String(), Method: http.MethodPost, Parameter: f.token,
			ParameterIn: "body-form"},
		Evidence: ev}
}
