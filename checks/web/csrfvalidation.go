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
	ruleCSRFJSONAsText         = "http.csrf.json-as-text"
)

// maxCSRFForms bounds the forms submitted.
const maxCSRFForms = 10

var (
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
			"altered, and as a cross-site form would send them; replays JSON requests a cookie authenticates as a " +
			"cross-site form could send them (text/plain); " +
			"and reports forms the server accepts either way.",
		Phase:         engine.PhaseActive,
		Writes:        true,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"csrf", "forms"},
		Rules:         []string{ruleCSRFNotValidated, ruleCSRFHeaderNotValidated, ruleCSRFJSONAsText},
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
	var held facts.Held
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
		if held.Hold(env, form.Method, form.Action.Path, inject.FormHazard(form)) {
			continue
		}
		if len(forms) < maxCSRFForms {
			forms = append(forms, csrfForm{page: f.Page, action: form.Action, token: token})
		}
	}
	for _, f := range forms {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := testCSRFForm(ctx, env, f); fd != nil {
			env.Emit(*fd)
		}
	}
	for _, r := range headerRequests(env, &held) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := testCSRFHeader(ctx, env, r); fd != nil {
			env.Emit(*fd)
		}
	}
	for _, r := range jsonRequests(env, &held) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := testCSRFJSON(ctx, env, r); fd != nil {
			env.Emit(*fd)
		}
	}
	held.Note(env, "were not submitted")
	return nil
}

// jsonRequests returns the POST requests with a JSON body the site's
// scripts made while rendered (same origin) with cookies, and with no
// token header or Authorization (headerRequests takes those): one per
// path, as headerRequests chooses them. A JSON content type can't be sent
// cross-site without the server's leave (a preflight), which is what
// such an API relies on.
func jsonRequests(env *engine.Env, held *facts.Held) []browser.Request {
	var out []browser.Request
	seen := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method != http.MethodPost || r.Cookie == "" || !strings.Contains(strings.ToLower(r.ContentType), "json") ||
			!json.Valid([]byte(r.Body)) || len(out) >= maxCSRFForms {
			continue
		}
		if hasHeader(r.Headers, "Authorization") {
			continue
		}
		token := false
		for k, v := range r.Headers {
			token = token || (csrfHeader.MatchString(k) && v != "")
		}
		u, err := url.Parse(r.URL)
		if token || err != nil || !strings.EqualFold(u.Host, env.Target.Host) || seen[u.Path] || graphQLReadOnly(r.Body) ||
			held.Hold(env, r.Method, u.Path, inject.RequestHazard(r.Method, u, r.ContentType, r.Body, inject.HeaderOf(r.Headers))) {
			continue
		}
		seen[u.Path] = true
		out = append(out, r)
	}
	return out
}

// sendJSON sends r's body with its cookies (or none) as contentType, from
// another site's Origin when crossSite.
func sendJSON(ctx context.Context, env *engine.Env, r browser.Request, contentType string, cookie, crossSite bool) *httpx.Exchange {
	req, err := http.NewRequestWithContext(httpx.Unwatched(ctx), r.Method, r.URL, strings.NewReader(r.Body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", contentType)
	if crossSite {
		req.Header.Set("Origin", crossSiteOrigin)
	}
	if cookie {
		req.Header.Set("Cookie", r.Cookie)
	}
	ex, err := doOnceMore(env, req)
	if err != nil {
		return nil
	}
	return ex
}

// testCSRFJSON replays a JSON request as captured (twice), without its
// cookies, and as a cross-site form could send it: the body as text/plain,
// another site's Origin. Answered without the cookies as it isn't with
// them, the cookies matter; answered cross-site as with JSON, the server
// read the JSON whatever its type (FastAPI before 0.65.2, CVE-2021-32677),
// and any site the user visits can send it.
func testCSRFJSON(ctx context.Context, env *engine.Env, r browser.Request) *finding.Finding {
	v1 := sendJSON(ctx, env, r, r.ContentType, true, false)
	v2 := sendJSON(ctx, env, r, r.ContentType, true, false)
	if v1 == nil || v2 == nil || v1.Response.StatusCode < 200 || v1.Response.StatusCode >= 300 || rejected(v1) {
		return nil
	}
	cmp := inject.NewComparer(v1, v2)
	if !cmp.Same(v1, v2) {
		return nil
	}
	anon := sendJSON(ctx, env, r, r.ContentType, false, false)
	if anon == nil || cmp.Same(anon, v1) {
		return nil // the cookies don't matter to it
	}
	cross := sendJSON(ctx, env, r, "text/plain", true, true)
	if cross == nil || rejected(cross) || !cmp.Same(cross, v1) {
		return nil
	}
	ev := cross.Evidence()
	ev.Label = "Sent as a cross-site form could (text/plain)"
	ev.Payload = "Content-Type: text/plain"
	ev.Data = map[string]string{"page": r.Page, "sent_as": "text/plain", "origin": crossSiteOrigin,
		"shown": "the JSON request, sent as text/plain from another site's Origin (as a form can), got the same answer " +
			"as with its JSON content type, and a different one without the cookies: any site its users visit can send it"}
	ev.Related = []finding.Exchange{v1.Exchange("As the site sends it"), anon.Exchange("Without the cookies")}
	u, _ := url.Parse(r.URL)
	loc := r.URL
	if u != nil {
		loc = u.String()
	}
	return &finding.Finding{RuleID: ruleCSRFJSONAsText, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: loc, Method: r.Method, Parameter: "Content-Type", ParameterIn: "header"},
		Evidence: ev}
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

// submit fetches the form fresh and submits it, with the token as served
// (token "" and !remove), replaced by token, or removed.
func submit(ctx context.Context, env *engine.Env, f csrfForm, replace func(string) string, remove bool) (*httpx.Exchange, string, bool) {
	fields, cookies, ok := fresh(ctx, env, f)
	if !ok {
		return nil, "", false
	}
	values := inject.FillForm(htmlx.Form{Method: http.MethodPost, Action: f.action, Fields: fields})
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

// rejectedAfter reports a submission rejected on the page its redirect
// leads to: a server that redirects and says why there (DVWA's checkToken
// redirects to index.php, which shows "CSRF token is incorrect"). The
// redirect is followed on the site only.
func rejectedAfter(ctx context.Context, env *engine.Env, ex *httpx.Exchange) bool {
	if rejected(ex) {
		return true
	}
	if s := ex.Response.StatusCode; s < 300 || s >= 400 {
		return false
	}
	loc, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location"))
	if err != nil || ex.Response.Header.Get("Location") == "" || !strings.EqualFold(loc.Host, ex.Request.URL.Host) {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return false
	}
	if c := ex.Request.Header.Get("Cookie"); c != "" {
		req.Header.Set("Cookie", c)
	}
	landing, err := env.HTTP.Do(req)
	return err == nil && rejected(landing)
}

// testCSRFForm submits a form with the real token twice, then an altered
// one and none, and reports a form that accepts either.
func testCSRFForm(ctx context.Context, env *engine.Env, f csrfForm) *finding.Finding {
	v1, t1, ok1 := submit(ctx, env, f, nil, false)
	v2, t2, ok2 := submit(ctx, env, f, nil, false)
	if !ok1 || !ok2 || rejectedAfter(ctx, env, v1) || rejectedAfter(ctx, env, v2) || !takesPost(v1) {
		return nil
	}
	// The real token's submission didn't go through either (the form again,
	// with its fields' errors: Kimai's invoice form with a date it couldn't
	// read): a framework that checks the token with the fields (Symfony),
	// and doesn't show the form's own error, answers a bad token the same.
	if refused(v1, f.action) {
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
func headerRequests(env *engine.Env, held *facts.Held) []headerRequest {
	var out []headerRequest
	seen := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || !strings.EqualFold(u.Host, env.Target.Host) || graphQLReadOnly(r.Body) ||
			held.Hold(env, r.Method, u.Path, inject.RequestHazard(r.Method, u, r.ContentType, r.Body, inject.HeaderOf(r.Headers))) {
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
	if !ok1 || !ok2 || rejectedAfter(ctx, env, v1) || rejectedAfter(ctx, env, v2) || !takesPost(v1) {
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
	bearer := hasHeader(r.req.Headers, "Authorization")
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

// hasHeader reports whether h holds a non-empty header name.
func hasHeader(h map[string]string, name string) bool {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v != ""
		}
	}
	return false
}

// fieldError marks a form's field that failed validation (Bootstrap's,
// Symfony's, Rails', and Django's classes).
var fieldError = regexp.MustCompile(`(?i)class="[^"]*\b(?:is-invalid|invalid-feedback|has-error|field_with_errors|errorlist|form-error|help-block-error)\b`)

// refused reports whether a submission's answer is the form again, its
// fields marked with errors: not accepted, whatever its token.
func refused(ex *httpx.Exchange, action *url.URL) bool {
	if ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 || !fieldError.Match(ex.Body) {
		return false
	}
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, f := range forms {
		if f.Action != nil && action != nil && f.Action.Path == action.Path {
			return true
		}
	}
	return false
}
