package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CSRFValidation{}) }

const (
	ruleCSRFNotValidated       = "http.csrf.token-not-validated"
	ruleCSRFHeaderNotValidated = "http.csrf.header-not-validated"
)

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
			"and replays the site's own state-changing requests that carry a token in a header with the header " +
			"altered, and as a cross-site form would send them; " +
			"and reports forms the server accepts either way.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"csrf", "forms"},
		Rules:         []string{ruleCSRFNotValidated, ruleCSRFHeaderNotValidated},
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
	for _, r := range headerRequests(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := testCSRFHeader(ctx, env, r); fd != nil {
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
	ex, err := doOnceMore(env, req)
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

// csrfHeader recognizes headers that carry an anti-CSRF token.
var csrfHeader = regexp.MustCompile(`(?i)^x-(?:csrf|xsrf)(?:-?token)?$|^(?:csrf|xsrf)-token$`)

// headerRequest is a captured request that carries a token in a header.
type headerRequest struct {
	req    browser.Request
	url    *url.URL
	header string // the token header's name
}

// headerRequests returns the state-changing requests the site's scripts
// made while rendered (same origin), that carry an anti-CSRF token header:
// one per method and path, without GraphQL queries or requests that look
// like deleting, signing out, or paying.
func headerRequests(env *engine.Env) []headerRequest {
	var out []headerRequest
	seen := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || !strings.EqualFold(u.Host, env.Target.Host) || destructive.MatchString(u.Path) || graphQLReadOnly(r.Body) {
			continue
		}
		name := ""
		for k, v := range r.Headers {
			if csrfHeader.MatchString(k) && v != "" {
				name = k
			}
		}
		if k := r.Method + " " + u.Path; name != "" && !seen[k] && len(out) < maxCSRFForms {
			seen[k] = true
			out = append(out, headerRequest{req: r, url: u, header: name})
		}
	}
	return out
}

// graphQLReadOnly reports a GraphQL body that only reads (a query, not a
// mutation).
func graphQLReadOnly(body string) bool {
	var gql struct {
		Query string `json:"query"`
	}
	if json.Unmarshal([]byte(body), &gql) != nil || gql.Query == "" {
		return false
	}
	return !strings.HasPrefix(strings.TrimSpace(gql.Query), "mutation")
}

// crossSiteOrigin is the Origin a cross-site request carries: another
// site's.
const crossSiteOrigin = "https://csrf-test.example"

// replayHeader replays a captured request with its token header set to
// value ("" removes it). crossSite sends it as a cross-site form could: no
// custom headers, the attacker's Origin, and a simple content type (a JSON
// body as text/plain).
func replayHeader(ctx context.Context, env *engine.Env, r headerRequest, value string, crossSite bool) (*httpx.Exchange, bool) {
	req, err := http.NewRequestWithContext(httpx.Unwatched(ctx), r.req.Method, r.url.String(), strings.NewReader(r.req.Body))
	if err != nil {
		return nil, false
	}
	if crossSite {
		ct := strings.ToLower(r.req.ContentType)
		if !strings.HasPrefix(ct, "application/x-www-form-urlencoded") && !strings.HasPrefix(ct, "multipart/form-data") {
			ct = "text/plain"
		}
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Origin", crossSiteOrigin)
	} else {
		for k, v := range r.req.Headers {
			switch strings.ToLower(k) {
			case "host", "content-length", "cookie":
				continue
			}
			req.Header.Set(k, v)
		}
		if value == "" {
			req.Header.Del(r.header)
		} else {
			req.Header.Set(r.header, value)
		}
	}
	if r.req.Cookie != "" {
		req.Header.Set("Cookie", r.req.Cookie)
	}
	ex, err := doOnceMore(env, req)
	return ex, err == nil
}

// doOnceMore sends a request, and once more after a transport error (a busy
// server dropping a connection), so one failure doesn't hide a result.
func doOnceMore(env *engine.Env, req *http.Request) (*httpx.Exchange, error) {
	ex, err := env.HTTP.Do(req)
	if err != nil && req.Context().Err() == nil {
		retry := req.Clone(req.Context())
		if req.GetBody != nil {
			if body, berr := req.GetBody(); berr == nil {
				retry.Body = body
			}
		}
		ex, err = env.HTTP.Do(retry)
	}
	return ex, err
}

// testCSRFHeader replays a request that carries a token header: twice as
// captured, then with the token altered, then (for a POST without an
// Authorization header, which a cross-site form can't send) as a cross-site
// form would. Accepted cross-site, the request has no effective CSRF
// protection; accepted with an altered token, only the header's presence
// protects it.
func testCSRFHeader(ctx context.Context, env *engine.Env, r headerRequest) *finding.Finding {
	token := r.req.Headers[r.header]
	v1, ok1 := replayHeader(ctx, env, r, token, false)
	v2, ok2 := replayHeader(ctx, env, r, token, false)
	if !ok1 || !ok2 || rejected(v1) || rejected(v2) || !takesPost(v1) {
		return nil
	}
	cmp := inject.NewComparer(v1, v2, token)
	if !cmp.Same(v1, v2, token) {
		return nil
	}
	accepts := func(ex *httpx.Exchange, ok bool, strip ...string) bool {
		return ok && !rejected(ex) && cmp.Same(ex, v1, strip...)
	}
	altered := alter(token)
	alt, okAlt := replayHeader(ctx, env, r, altered, false)
	alteredOK := accepts(alt, okAlt, token, altered)

	crossOK := false
	var cross *httpx.Exchange
	_, bearer := headerValue(r.req.Headers, "Authorization")
	if r.req.Method == http.MethodPost && !bearer {
		var ok bool
		cross, ok = replayHeader(ctx, env, r, "", true)
		crossOK = accepts(cross, ok, token)
	}
	if !alteredOK && !crossOK {
		return nil
	}
	rule, shown, label := ruleCSRFHeaderNotValidated, alt, "Token header altered"
	how := "the request with the token header altered got the same response as with the real token; only the " +
		"header's presence protects it"
	if crossOK {
		rule, shown, label = ruleCSRFNotValidated, cross, "Sent as a cross-site form would"
		how = "the request sent as a cross-site form would (no token header, another site's Origin, a simple " +
			"content type) got the same response as with the real token"
	}
	ev := shown.Evidence()
	ev.Label = label
	ev.Data = map[string]string{
		"token_in": "header " + r.header, "page": r.req.Page, "how": how,
		"altered_token_accepted": strconv.FormatBool(alteredOK),
	}
	if crossOK {
		ev.Data["sent_as"] = cross.Request.Header.Get("Content-Type")
		ev.Data["accepted"] = "sent cross-site"
	}
	ev.Related = []finding.Exchange{v1.Exchange("Real token")}
	if crossOK && okAlt {
		ev.Related = append(ev.Related, alt.Exchange("Token header altered"))
	}
	return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: r.url.String(), Method: r.req.Method, Parameter: r.header, ParameterIn: "header"},
		Evidence: ev}
}

func headerValue(h map[string]string, name string) (string, bool) {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v, v != ""
		}
	}
	return "", false
}
